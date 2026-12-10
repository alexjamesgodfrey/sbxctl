//! Self-contained async RFC 5531 / RFC 1813 read-only NFSv3 + MOUNTv3 TCP server.

use crate::vfs_impl::{NfsErr, NfsVfs, VfsAttr};
use std::io;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

const RPC_CALL: u32 = 0;
const RPC_REPLY: u32 = 1;
const MSG_ACCEPTED: u32 = 0;
const SUCCESS: u32 = 0;
const PROG_UNAVAIL: u32 = 1;
const PROG_MISMATCH: u32 = 2;
const PROC_UNAVAIL: u32 = 3;
const GARBAGE_ARGS: u32 = 4;

const PROG_NFS: u32 = 100_003;
const PROG_MOUNT: u32 = 100_005;
const PROG_NFSACL: u32 = 100_227;
const NFS_ACL_MASK: u32 = 0x000f;

const ACCESS3_READ: u32 = 0x0001;
const ACCESS3_LOOKUP: u32 = 0x0002;
const ACCESS3_EXECUTE: u32 = 0x0020;

const MAX_RPC_RECORD_BYTES: usize = 4 * 1024 * 1024;

pub struct NfsServer {
    listener: TcpListener,
    port: u16,
    vfs: Arc<NfsVfs>,
}

impl NfsServer {
    pub async fn bind(addr: &str, vfs: NfsVfs) -> io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let port = listener.local_addr()?.port();
        Ok(Self {
            listener,
            port,
            vfs: Arc::new(vfs),
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub async fn serve_forever(self) -> io::Result<()> {
        loop {
            let (sock, _) = self.listener.accept().await?;
            let _ = sock.set_nodelay(true);
            let vfs = self.vfs.clone();
            tokio::spawn(async move {
                let _ = handle_tcp_conn(sock, vfs).await;
            });
        }
    }
}

async fn read_rpc_record(rd: &mut tokio::net::tcp::OwnedReadHalf) -> io::Result<Option<Vec<u8>>> {
    let mut record = Vec::new();
    loop {
        let mut hdr = [0u8; 4];
        match rd.read_exact(&mut hdr).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && record.is_empty() => {
                return Ok(None);
            }
            Err(e) => return Err(e),
        }
        let val = u32::from_be_bytes(hdr);
        let is_last = (val & 0x8000_0000) != 0;
        let len = (val & 0x7fff_ffff) as usize;
        if record.len().saturating_add(len) > MAX_RPC_RECORD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "RPC record exceeds limit",
            ));
        }
        let start = record.len();
        record.resize(start + len, 0);
        rd.read_exact(&mut record[start..]).await?;
        if is_last {
            return Ok(Some(record));
        }
    }
}

async fn handle_tcp_conn(sock: TcpStream, vfs: Arc<NfsVfs>) -> io::Result<()> {
    let (mut rd, mut wr) = sock.into_split();
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);

    let writer_task = tokio::spawn(async move {
        while let Some(payload) = rx.recv().await {
            let hdr = (0x8000_0000u32 | (payload.len() as u32)).to_be_bytes();
            if wr.write_all(&hdr).await.is_err() || wr.write_all(&payload).await.is_err() {
                break;
            }
        }
    });

    while let Some(rec) = read_rpc_record(&mut rd).await? {
        let vfs_c = vfs.clone();
        let tx_c = tx.clone();
        tokio::spawn(async move {
            let reply = dispatch_rpc(&rec, &vfs_c).await;
            let _ = tx_c.send(reply).await;
        });
    }
    drop(tx);
    let _ = writer_task.await;
    Ok(())
}

struct XdrReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> XdrReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn u32(&mut self) -> Result<u32, ()> {
        if self.pos + 4 > self.buf.len() {
            return Err(());
        }
        let v = u32::from_be_bytes(self.buf[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(v)
    }

    fn u64(&mut self) -> Result<u64, ()> {
        if self.pos + 8 > self.buf.len() {
            return Err(());
        }
        let v = u64::from_be_bytes(self.buf[self.pos..self.pos + 8].try_into().unwrap());
        self.pos += 8;
        Ok(v)
    }

    fn bytes_fixed<const N: usize>(&mut self) -> Result<[u8; N], ()> {
        if self.pos + N > self.buf.len() {
            return Err(());
        }
        let mut out = [0u8; N];
        out.copy_from_slice(&self.buf[self.pos..self.pos + N]);
        self.pos += N;
        Ok(out)
    }

    fn opaque(&mut self) -> Result<&'a [u8], ()> {
        let len = self.u32()? as usize;
        let pad = (4 - (len % 4)) % 4;
        let total = len.checked_add(pad).ok_or(())?;
        if self.pos + total > self.buf.len() {
            return Err(());
        }
        let slice = &self.buf[self.pos..self.pos + len];
        self.pos += total;
        Ok(slice)
    }
}

#[inline]
fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

#[inline]
fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

#[inline]
fn put_opaque(out: &mut Vec<u8>, data: &[u8]) {
    put_u32(out, data.len() as u32);
    out.extend_from_slice(data);
    let pad = (4 - (data.len() % 4)) % 4;
    if pad > 0 {
        out.resize(out.len() + pad, 0);
    }
}

#[inline]
fn put_accept_hdr(out: &mut Vec<u8>, xid: u32, accept_stat: u32) {
    put_u32(out, xid);
    put_u32(out, RPC_REPLY);
    put_u32(out, MSG_ACCEPTED);
    put_u32(out, 0); // AUTH_NULL
    put_u32(out, 0); // len
    put_u32(out, accept_stat);
}

#[inline]
fn put_fattr3(out: &mut Vec<u8>, a: &VfsAttr) {
    put_u32(out, a.ftype);
    put_u32(out, a.mode);
    put_u32(out, a.nlink);
    put_u32(out, a.uid);
    put_u32(out, a.gid);
    put_u64(out, a.size);
    put_u64(out, a.used);
    put_u32(out, a.rdev_major);
    put_u32(out, a.rdev_minor);
    put_u64(out, a.fsid);
    put_u64(out, a.fileid);
    // atime, mtime, ctime
    for _ in 0..3 {
        put_u32(out, a.mtime_sec);
        put_u32(out, a.mtime_nsec);
    }
}

#[inline]
fn put_post_op_attr(out: &mut Vec<u8>, attr: Option<&VfsAttr>) {
    match attr {
        Some(a) => {
            put_u32(out, 1);
            put_fattr3(out, a);
        }
        None => put_u32(out, 0),
    }
}

#[inline]
fn put_wcc_void(out: &mut Vec<u8>) {
    put_u32(out, 0); // pre_op void
    put_u32(out, 0); // post_op void
}

async fn dispatch_rpc(rec: &[u8], vfs: &Arc<NfsVfs>) -> Vec<u8> {
    let mut rd = XdrReader::new(rec);
    let mut out = Vec::with_capacity(256);
    let Ok(xid) = rd.u32() else {
        put_accept_hdr(&mut out, 0, GARBAGE_ARGS);
        return out;
    };
    let Ok(msg_type) = rd.u32() else {
        put_accept_hdr(&mut out, xid, GARBAGE_ARGS);
        return out;
    };
    if msg_type != RPC_CALL {
        put_accept_hdr(&mut out, xid, GARBAGE_ARGS);
        return out;
    }
    let (Ok(rpcvers), Ok(prog), Ok(vers), Ok(proc_num)) =
        (rd.u32(), rd.u32(), rd.u32(), rd.u32())
    else {
        put_accept_hdr(&mut out, xid, GARBAGE_ARGS);
        return out;
    };
    if rpcvers != 2 {
        put_u32(&mut out, xid);
        put_u32(&mut out, RPC_REPLY);
        put_u32(&mut out, 1); // MSG_DENIED
        put_u32(&mut out, 0); // RPC_MISMATCH
        put_u32(&mut out, 2);
        put_u32(&mut out, 2);
        return out;
    }
    // Skip cred & verf
    if rd.u32().is_err() || rd.opaque().is_err() || rd.u32().is_err() || rd.opaque().is_err() {
        put_accept_hdr(&mut out, xid, GARBAGE_ARGS);
        return out;
    }

    match prog {
        PROG_MOUNT => {
            if vers != 3 {
                put_accept_hdr(&mut out, xid, PROG_MISMATCH);
                put_u32(&mut out, 3);
                put_u32(&mut out, 3);
                return out;
            }
            handle_mount3(xid, proc_num, &mut rd, vfs, &mut out);
        }
        PROG_NFS => {
            if vers != 3 {
                put_accept_hdr(&mut out, xid, PROG_MISMATCH);
                put_u32(&mut out, 3);
                put_u32(&mut out, 3);
                return out;
            }
            handle_nfs3(xid, proc_num, &mut rd, vfs, &mut out).await;
        }
        PROG_NFSACL => {
            if vers != 3 {
                put_accept_hdr(&mut out, xid, PROG_MISMATCH);
                put_u32(&mut out, 3);
                put_u32(&mut out, 3);
                return out;
            }
            handle_nfsacl3(xid, proc_num, &mut rd, vfs, &mut out);
        }
        _ => {
            put_accept_hdr(&mut out, xid, PROG_UNAVAIL);
        }
    }
    out
}

fn handle_mount3(
    xid: u32,
    proc_num: u32,
    rd: &mut XdrReader<'_>,
    vfs: &Arc<NfsVfs>,
    out: &mut Vec<u8>,
) {
    match proc_num {
        0 => put_accept_hdr(out, xid, SUCCESS), // NULL
        1 => {
            // MNT
            let Ok(path) = rd.opaque() else {
                put_accept_hdr(out, xid, GARBAGE_ARGS);
                return;
            };
            put_accept_hdr(out, xid, SUCCESS);
            match vfs.path_to_fid(path) {
                Ok(fid) => {
                    let fh = vfs.fid_to_fh(fid);
                    put_u32(out, 0); // MNT3_OK
                    put_opaque(out, &fh);
                    put_u32(out, 2); // auth_flavors len
                    put_u32(out, 0); // AUTH_NULL
                    put_u32(out, 1); // AUTH_UNIX
                }
                Err(_) => {
                    put_u32(out, 2); // MNT3ERR_NOENT
                }
            }
        }
        2 => {
            // DUMP
            put_accept_hdr(out, xid, SUCCESS);
            put_u32(out, 0);
        }
        3 | 4 => {
            // UMNT / UMNTALL
            put_accept_hdr(out, xid, SUCCESS);
        }
        5 => {
            // EXPORT
            put_accept_hdr(out, xid, SUCCESS);
            put_u32(out, 1);
            put_opaque(out, b"/");
            put_u32(out, 0); // groups
            put_u32(out, 0); // no more exports
        }
        _ => put_accept_hdr(out, xid, PROC_UNAVAIL),
    }
}

fn handle_nfsacl3(
    xid: u32,
    proc_num: u32,
    rd: &mut XdrReader<'_>,
    vfs: &Arc<NfsVfs>,
    out: &mut Vec<u8>,
) {
    match proc_num {
        0 => put_accept_hdr(out, xid, SUCCESS), // ACLPROC3_NULL
        1 => {
            // ACLPROC3_GETACL: Linux NFSv3 always sets SB_POSIXACL and calls GETACL even on `noacl`
            // mounts when checking non-owner mode/group permissions; return empty ACLs so Linux caches "no ACL".
            let (Ok(fh), Ok(req_mask)) = (rd.opaque(), rd.u32()) else {
                put_accept_hdr(out, xid, GARBAGE_ARGS);
                return;
            };
            put_accept_hdr(out, xid, SUCCESS);
            match vfs.fh_to_fid(fh).and_then(|fid| vfs.getattr(fid)) {
                Ok(a) => {
                    put_u32(out, 0); // NFS3_OK
                    put_post_op_attr(out, Some(&a));
                    put_u32(out, req_mask & NFS_ACL_MASK);
                    put_u32(out, 0); // acl_access count
                    put_u32(out, 0); // acl_access array len
                    put_u32(out, 0); // acl_default count
                    put_u32(out, 0); // acl_default array len
                }
                Err(e) => {
                    put_u32(out, e as u32);
                }
            }
        }
        2 => {
            // ACLPROC3_SETACL
            put_accept_hdr(out, xid, SUCCESS);
            put_u32(out, NfsErr::Rofs as u32);
        }
        _ => put_accept_hdr(out, xid, PROC_UNAVAIL),
    }
}

async fn handle_nfs3(
    xid: u32,
    proc_num: u32,
    rd: &mut XdrReader<'_>,
    vfs: &Arc<NfsVfs>,
    out: &mut Vec<u8>,
) {
    match proc_num {
        0 => put_accept_hdr(out, xid, SUCCESS), // NULL
        1 => {
            // GETATTR
            let Ok(fh) = rd.opaque() else {
                put_accept_hdr(out, xid, GARBAGE_ARGS);
                return;
            };
            put_accept_hdr(out, xid, SUCCESS);
            match vfs.fh_to_fid(fh).and_then(|fid| vfs.getattr(fid)) {
                Ok(a) => {
                    put_u32(out, 0);
                    put_fattr3(out, &a);
                }
                Err(e) => put_u32(out, e as u32),
            }
        }
        3 => {
            // LOOKUP
            let (Ok(dir_fh), Ok(name)) = (rd.opaque(), rd.opaque()) else {
                put_accept_hdr(out, xid, GARBAGE_ARGS);
                return;
            };
            put_accept_hdr(out, xid, SUCCESS);
            let Ok(dir_fid) = vfs.fh_to_fid(dir_fh) else {
                put_u32(out, NfsErr::Stale as u32);
                put_post_op_attr(out, None);
                return;
            };
            let dir_attr = vfs.getattr(dir_fid).ok();
            match vfs
                .lookup(dir_fid, name)
                .and_then(|fid| Ok((fid, vfs.getattr(fid)?)))
            {
                Ok((fid, attr)) => {
                    put_u32(out, 0);
                    put_opaque(out, &vfs.fid_to_fh(fid));
                    put_post_op_attr(out, Some(&attr));
                    put_post_op_attr(out, dir_attr.as_ref());
                }
                Err(e) => {
                    put_u32(out, e as u32);
                    put_post_op_attr(out, dir_attr.as_ref());
                }
            }
        }
        4 => {
            // ACCESS
            let (Ok(fh), Ok(req_access)) = (rd.opaque(), rd.u32()) else {
                put_accept_hdr(out, xid, GARBAGE_ARGS);
                return;
            };
            put_accept_hdr(out, xid, SUCCESS);
            let Ok(fid) = vfs.fh_to_fid(fh) else {
                put_u32(out, NfsErr::Stale as u32);
                put_post_op_attr(out, None);
                return;
            };
            match vfs.getattr(fid) {
                Ok(a) => {
                    let mut allowed = ACCESS3_READ;
                    if a.ftype == 2 {
                        allowed |= ACCESS3_LOOKUP | ACCESS3_EXECUTE;
                    } else if (a.mode & 0o111) != 0 {
                        allowed |= ACCESS3_EXECUTE;
                    }
                    put_u32(out, 0);
                    put_post_op_attr(out, Some(&a));
                    put_u32(out, req_access & allowed);
                }
                Err(e) => {
                    put_u32(out, e as u32);
                    put_post_op_attr(out, None);
                }
            }
        }
        5 => {
            // READLINK
            let Ok(fh) = rd.opaque() else {
                put_accept_hdr(out, xid, GARBAGE_ARGS);
                return;
            };
            put_accept_hdr(out, xid, SUCCESS);
            let Ok(fid) = vfs.fh_to_fid(fh) else {
                put_u32(out, NfsErr::Stale as u32);
                put_post_op_attr(out, None);
                return;
            };
            let attr = vfs.getattr(fid).ok();
            match vfs.readlink(fid) {
                Ok(target) => {
                    put_u32(out, 0);
                    put_post_op_attr(out, attr.as_ref());
                    put_opaque(out, &target);
                }
                Err(e) => {
                    put_u32(out, e as u32);
                    put_post_op_attr(out, attr.as_ref());
                }
            }
        }
        6 => {
            // READ
            let (Ok(fh), Ok(offset), Ok(count)) = (rd.opaque(), rd.u64(), rd.u32()) else {
                put_accept_hdr(out, xid, GARBAGE_ARGS);
                return;
            };
            put_accept_hdr(out, xid, SUCCESS);
            let Ok(fid) = vfs.fh_to_fid(fh) else {
                put_u32(out, NfsErr::Stale as u32);
                put_post_op_attr(out, None);
                return;
            };
            let clamped = count.min(MAX_RPC_RECORD_BYTES as u32 - 512);
            let attr = vfs.getattr(fid).ok();
            match vfs.read(fid, offset, clamped).await {
                Ok((bytes, eof)) => {
                    put_u32(out, 0);
                    put_post_op_attr(out, attr.as_ref());
                    put_u32(out, bytes.len() as u32);
                    put_u32(out, if eof { 1 } else { 0 });
                    put_opaque(out, &bytes);
                }
                Err(e) => {
                    put_u32(out, e as u32);
                    put_post_op_attr(out, attr.as_ref());
                }
            }
        }
        16 => {
            // READDIR
            let (Ok(dir_fh), Ok(cookie), Ok(_verf), Ok(count)) =
                (rd.opaque(), rd.u64(), rd.bytes_fixed::<8>(), rd.u32())
            else {
                put_accept_hdr(out, xid, GARBAGE_ARGS);
                return;
            };
            put_accept_hdr(out, xid, SUCCESS);
            let Ok(dir_fid) = vfs.fh_to_fid(dir_fh) else {
                put_u32(out, NfsErr::Stale as u32);
                put_post_op_attr(out, None);
                return;
            };
            let dir_attr = vfs.getattr(dir_fid).ok();
            let max_entries = ((count as usize) / 24).clamp(16, 4096);
            match vfs.readdir(dir_fid, cookie, max_entries, false) {
                Ok((entries, all_fit)) => {
                    let base_len = out.len();
                    put_u32(out, 0);
                    put_post_op_attr(out, dir_attr.as_ref());
                    out.extend_from_slice(&[0u8; 8]); // cookieverf
                    let mut wrote = 0usize;
                    let mut truncated = false;
                    let budget = (count as usize).max(256);
                    for ent in entries {
                        let name_pad = ent.name.len().div_ceil(4) * 4;
                        let need = 4 + 8 + 4 + name_pad + 8;
                        if wrote > 0 && (out.len() - base_len) + need + 8 > budget {
                            truncated = true;
                            break;
                        }
                        put_u32(out, 1);
                        put_u64(out, ent.fileid);
                        put_opaque(out, &ent.name);
                        put_u64(out, ent.cookie);
                        wrote += 1;
                    }
                    put_u32(out, 0);
                    put_u32(out, if all_fit && !truncated { 1 } else { 0 });
                }
                Err(e) => {
                    put_u32(out, e as u32);
                    put_post_op_attr(out, dir_attr.as_ref());
                }
            }
        }
        17 => {
            // READDIRPLUS
            let (Ok(dir_fh), Ok(cookie), Ok(_verf), Ok(dircount), Ok(maxcount)) = (
                rd.opaque(),
                rd.u64(),
                rd.bytes_fixed::<8>(),
                rd.u32(),
                rd.u32(),
            ) else {
                put_accept_hdr(out, xid, GARBAGE_ARGS);
                return;
            };
            put_accept_hdr(out, xid, SUCCESS);
            let Ok(dir_fid) = vfs.fh_to_fid(dir_fh) else {
                put_u32(out, NfsErr::Stale as u32);
                put_post_op_attr(out, None);
                return;
            };
            let dir_attr = vfs.getattr(dir_fid).ok();
            let max_entries = ((dircount as usize) / 24).clamp(16, 4096);
            match vfs.readdir(dir_fid, cookie, max_entries, true) {
                Ok((entries, all_fit)) => {
                    let base_len = out.len();
                    put_u32(out, 0);
                    put_post_op_attr(out, dir_attr.as_ref());
                    out.extend_from_slice(&[0u8; 8]); // cookieverf
                    let mut wrote = 0usize;
                    let mut dir_used = 0usize;
                    let mut truncated = false;
                    let max_b = (maxcount as usize).max(512);
                    let dir_b = (dircount as usize).max(256);
                    for ent in entries {
                        let name_pad = ent.name.len().div_ceil(4) * 4;
                        let d_cost = 8 + 4 + name_pad + 8;
                        let attr_cost = if ent.attr.is_some() { 4 + 84 } else { 4 };
                        let total_cost = 4 + d_cost + attr_cost + 4 + 4 + 16;
                        if wrote > 0
                            && (dir_used + d_cost > dir_b
                                || (out.len() - base_len) + total_cost + 8 > max_b)
                        {
                            truncated = true;
                            break;
                        }
                        put_u32(out, 1);
                        put_u64(out, ent.fileid);
                        put_opaque(out, &ent.name);
                        put_u64(out, ent.cookie);
                        put_post_op_attr(out, ent.attr.as_ref());
                        put_u32(out, 1); // name_handle present
                        put_opaque(out, &vfs.fid_to_fh(ent.fileid));
                        dir_used += d_cost;
                        wrote += 1;
                    }
                    put_u32(out, 0);
                    put_u32(out, if all_fit && !truncated { 1 } else { 0 });
                }
                Err(e) => {
                    put_u32(out, e as u32);
                    put_post_op_attr(out, dir_attr.as_ref());
                }
            }
        }
        18 => {
            // FSSTAT
            let Ok(fh) = rd.opaque() else {
                put_accept_hdr(out, xid, GARBAGE_ARGS);
                return;
            };
            put_accept_hdr(out, xid, SUCCESS);
            let attr = vfs.fh_to_fid(fh).and_then(|f| vfs.getattr(f)).ok();
            put_u32(out, 0);
            put_post_op_attr(out, attr.as_ref());
            put_u64(out, 1u64 << 40); // tbytes
            put_u64(out, 0); // fbytes
            put_u64(out, 0); // abytes
            put_u64(out, 10_000_000); // tfiles
            put_u64(out, 0); // ffiles
            put_u64(out, 0); // afiles
            put_u32(out, u32::MAX); // invarsec
        }
        19 => {
            // FSINFO
            let Ok(fh) = rd.opaque() else {
                put_accept_hdr(out, xid, GARBAGE_ARGS);
                return;
            };
            put_accept_hdr(out, xid, SUCCESS);
            let attr = vfs.fh_to_fid(fh).and_then(|f| vfs.getattr(f)).ok();
            put_u32(out, 0);
            put_post_op_attr(out, attr.as_ref());
            put_u32(out, 1_048_576); // rtmax
            put_u32(out, 131_072); // rtpref
            put_u32(out, 4096); // rtmult
            put_u32(out, 65_536); // wtmax
            put_u32(out, 65_536); // wtpref
            put_u32(out, 4096); // wtmult
            put_u32(out, 65_536); // dtpref
            put_u64(out, 1u64 << 40); // maxfilesize
            put_u32(out, 1); // time_delta sec
            put_u32(out, 0); // time_delta nsec
            put_u32(out, 0x0001 | 0x0002 | 0x0008); // FSF_LINK | FSF_SYMLINK | FSF_HOMOGENEOUS
        }
        20 => {
            // PATHCONF
            let Ok(fh) = rd.opaque() else {
                put_accept_hdr(out, xid, GARBAGE_ARGS);
                return;
            };
            put_accept_hdr(out, xid, SUCCESS);
            let attr = vfs.fh_to_fid(fh).and_then(|f| vfs.getattr(f)).ok();
            put_u32(out, 0);
            put_post_op_attr(out, attr.as_ref());
            put_u32(out, 65_535); // linkmax
            put_u32(out, 4096); // name_max
            put_u32(out, 1); // no_trunc
            put_u32(out, 1); // chown_restricted
            put_u32(out, 0); // case_insensitive
            put_u32(out, 1); // case_preserving
        }
        // Mutating NFSv3 procedures -> NFS3ERR_ROFS
        2 | 7..=13 | 21 => {
            put_accept_hdr(out, xid, SUCCESS);
            put_u32(out, NfsErr::Rofs as u32);
            put_wcc_void(out);
        }
        14 => {
            // RENAME -> two wcc_data structs
            put_accept_hdr(out, xid, SUCCESS);
            put_u32(out, NfsErr::Rofs as u32);
            put_wcc_void(out);
            put_wcc_void(out);
        }
        15 => {
            // LINK -> post_op_attr + wcc_data
            put_accept_hdr(out, xid, SUCCESS);
            put_u32(out, NfsErr::Rofs as u32);
            put_post_op_attr(out, None);
            put_wcc_void(out);
        }
        _ => put_accept_hdr(out, xid, PROC_UNAVAIL),
    }
}
