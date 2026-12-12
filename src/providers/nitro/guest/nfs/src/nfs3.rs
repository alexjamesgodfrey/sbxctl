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
const MSG_DENIED: u32 = 1;
const AUTH_ERROR: u32 = 1;
const AUTH_BADCRED: u32 = 1;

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
    require_priv_port: bool,
}

impl NfsServer {
    #[cfg(test)]
    pub async fn bind(addr: &str, vfs: NfsVfs) -> io::Result<Self> {
        Self::bind_with_opts(addr, vfs, false).await
    }

    pub async fn bind_with_opts(addr: &str, vfs: NfsVfs, require_priv_port: bool) -> io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let port = listener.local_addr()?.port();
        Ok(Self { listener, port, vfs: Arc::new(vfs), require_priv_port })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub async fn serve_forever(self) -> io::Result<()> {
        loop {
            let (sock, peer) = self.listener.accept().await?;
            if self.require_priv_port && peer.port() >= 1024 {
                continue;
            }
            let _ = sock.set_nodelay(true);
            let (vfs, require_auth_sys) = (self.vfs.clone(), self.require_priv_port);
            tokio::spawn(async move {
                let _ = handle_tcp_conn(sock, vfs, require_auth_sys).await;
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
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && record.is_empty() => return Ok(None),
            Err(e) => return Err(e),
        }
        let val = u32::from_be_bytes(hdr);
        let len = (val & 0x7fff_ffff) as usize;
        if record.len().saturating_add(len) > MAX_RPC_RECORD_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "RPC record exceeds limit"));
        }
        let start = record.len();
        record.resize(start + len, 0);
        rd.read_exact(&mut record[start..]).await?;
        if (val & 0x8000_0000) != 0 {
            return Ok(Some(record));
        }
    }
}

async fn handle_tcp_conn(sock: TcpStream, vfs: Arc<NfsVfs>, require_auth_sys: bool) -> io::Result<()> {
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
        let (vfs_c, tx_c) = (vfs.clone(), tx.clone());
        tokio::spawn(async move {
            let _ = tx_c.send(dispatch_rpc(&rec, &vfs_c, require_auth_sys).await).await;
        });
    }
    drop(tx);
    let _ = writer_task.await;
    Ok(())
}

pub(crate) struct XdrReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> XdrReader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub(crate) fn take<const N: usize>(&mut self) -> Result<[u8; N], ()> {
        if self.pos.checked_add(N).is_none_or(|e| e > self.buf.len()) {
            return Err(());
        }
        let out: [u8; N] = self.buf[self.pos..self.pos + N].try_into().unwrap();
        self.pos += N;
        Ok(out)
    }

    pub(crate) fn u32(&mut self) -> Result<u32, ()> {
        Ok(u32::from_be_bytes(self.take::<4>()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, ()> {
        Ok(u64::from_be_bytes(self.take::<8>()?))
    }

    pub(crate) fn opaque(&mut self) -> Result<&'a [u8], ()> {
        let len = self.u32()? as usize;
        let total = len.checked_add((4 - (len % 4)) % 4).ok_or(())?;
        if self.pos.checked_add(total).is_none_or(|e| e > self.buf.len()) {
            return Err(());
        }
        let slice = &self.buf[self.pos..self.pos + len];
        self.pos += total;
        Ok(slice)
    }
}

#[inline]
pub(crate) fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

#[inline]
pub(crate) fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_u32s(out: &mut Vec<u8>, vals: &[u32]) {
    for &v in vals {
        put_u32(out, v);
    }
}

fn put_u64s(out: &mut Vec<u8>, vals: &[u64]) {
    for &v in vals {
        put_u64(out, v);
    }
}

#[inline]
pub(crate) fn put_opaque(out: &mut Vec<u8>, data: &[u8]) {
    put_u32(out, data.len() as u32);
    out.extend_from_slice(data);
    let pad = (4 - (data.len() % 4)) % 4;
    if pad > 0 {
        out.resize(out.len() + pad, 0);
    }
}

#[inline]
fn put_accept_hdr(out: &mut Vec<u8>, xid: u32, accept_stat: u32) {
    put_u32s(out, &[xid, RPC_REPLY, MSG_ACCEPTED, 0, 0, accept_stat]);
}

#[inline]
fn put_fattr3(out: &mut Vec<u8>, a: &VfsAttr) {
    put_u32s(out, &[a.ftype, a.mode, a.nlink, a.uid, a.gid]);
    put_u64s(out, &[a.size, a.used]);
    put_u32s(out, &[a.rdev_major, a.rdev_minor]);
    put_u64s(out, &[a.fsid, a.fileid]);
    for _ in 0..3 {
        put_u32s(out, &[a.mtime_sec, a.mtime_nsec]);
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
fn put_nfs_err(out: &mut Vec<u8>, e: NfsErr, attr: Option<&VfsAttr>) {
    put_u32(out, e as u32);
    put_post_op_attr(out, attr);
}

fn decode_fh_or_stale(out: &mut Vec<u8>, vfs: &NfsVfs, fh: &[u8]) -> Option<u64> {
    match vfs.fh_to_fid(fh) {
        Ok(fid) => Some(fid),
        Err(e) => {
            put_nfs_err(out, e, None);
            None
        }
    }
}

#[derive(Debug, Clone)]
enum RpcCred {
    Null,
    Sys { uid: u32, gid: u32, aux_gids: Vec<u32> },
    Other,
}

fn parse_cred(flavor: u32, body: &[u8]) -> Result<RpcCred, ()> {
    match flavor {
        0 => Ok(RpcCred::Null),
        1 => {
            let mut crd = XdrReader::new(body);
            let _stamp = crd.u32()?;
            let _mach = crd.opaque()?;
            let (uid, gid, glen) = (crd.u32()?, crd.u32()?, crd.u32()?);
            if glen > 64 {
                return Err(());
            }
            let mut aux_gids = Vec::with_capacity(glen as usize);
            for _ in 0..glen {
                aux_gids.push(crd.u32()?);
            }
            Ok(RpcCred::Sys { uid, gid, aux_gids })
        }
        _ => Ok(RpcCred::Other),
    }
}

fn allowed_access(a: &VfsAttr, cred: &RpcCred) -> u32 {
    let mut allowed = 0u32;
    match cred {
        RpcCred::Sys { uid: 0, .. } => {
            allowed |= ACCESS3_READ;
            if a.ftype == 2 {
                allowed |= ACCESS3_LOOKUP | ACCESS3_EXECUTE;
            } else if (a.mode & 0o111) != 0 {
                allowed |= ACCESS3_EXECUTE;
            }
        }
        RpcCred::Sys { uid, gid, aux_gids } => {
            let perm = if *uid == a.uid {
                (a.mode >> 6) & 0o7
            } else if *gid == a.gid || aux_gids.contains(&a.gid) {
                (a.mode >> 3) & 0o7
            } else {
                a.mode & 0o7
            };
            if (perm & 0o4) != 0 {
                allowed |= ACCESS3_READ;
            }
            if (perm & 0o1) != 0 {
                allowed |= if a.ftype == 2 { ACCESS3_LOOKUP | ACCESS3_EXECUTE } else { ACCESS3_EXECUTE };
            }
        }
        RpcCred::Null => {
            let perm = a.mode & 0o7;
            if (perm & 0o4) != 0 {
                allowed |= ACCESS3_READ;
            }
            if (perm & 0o1) != 0 {
                allowed |= if a.ftype == 2 { ACCESS3_LOOKUP | ACCESS3_EXECUTE } else { ACCESS3_EXECUTE };
            }
        }
        RpcCred::Other => {}
    }
    allowed
}

async fn dispatch_rpc(rec: &[u8], vfs: &Arc<NfsVfs>, require_auth_sys: bool) -> Vec<u8> {
    let mut rd = XdrReader::new(rec);
    let mut out = Vec::with_capacity(256);
    let Ok(xid) = rd.u32() else {
        put_accept_hdr(&mut out, 0, GARBAGE_ARGS);
        return out;
    };
    let (Ok(msg_type), Ok(rpcvers), Ok(prog), Ok(vers), Ok(proc_num)) =
        (rd.u32(), rd.u32(), rd.u32(), rd.u32(), rd.u32())
    else {
        put_accept_hdr(&mut out, xid, GARBAGE_ARGS);
        return out;
    };
    if msg_type != RPC_CALL {
        put_accept_hdr(&mut out, xid, GARBAGE_ARGS);
        return out;
    }
    if rpcvers != 2 {
        put_u32s(&mut out, &[xid, RPC_REPLY, 1, 0, 2, 2]);
        return out;
    }
    let (Ok(cred_flavor), Ok(cred_body), Ok(_verf_flavor), Ok(_verf_body)) =
        (rd.u32(), rd.opaque(), rd.u32(), rd.opaque())
    else {
        put_accept_hdr(&mut out, xid, GARBAGE_ARGS);
        return out;
    };
    let Ok(cred) = parse_cred(cred_flavor, cred_body) else {
        put_u32s(&mut out, &[xid, RPC_REPLY, MSG_DENIED, AUTH_ERROR, AUTH_BADCRED]);
        return out;
    };
    if !matches!(prog, PROG_MOUNT | PROG_NFS | PROG_NFSACL) {
        put_accept_hdr(&mut out, xid, PROG_UNAVAIL);
        return out;
    }
    if vers != 3 {
        put_accept_hdr(&mut out, xid, PROG_MISMATCH);
        put_u32s(&mut out, &[3, 3]);
        return out;
    }
    if require_auth_sys && prog == PROG_NFS && proc_num != 0 && !matches!(cred, RpcCred::Sys { .. }) {
        put_u32s(&mut out, &[xid, RPC_REPLY, MSG_DENIED, AUTH_ERROR, AUTH_BADCRED]);
        return out;
    }

    let res = match prog {
        PROG_MOUNT => handle_mount3(xid, proc_num, &mut rd, vfs, &mut out),
        PROG_NFSACL => handle_nfsacl3(xid, proc_num, &mut rd, vfs, &mut out),
        PROG_NFS => handle_nfs3(xid, proc_num, &mut rd, vfs, &cred, &mut out).await,
        _ => unreachable!(),
    };
    if res.is_err() {
        put_accept_hdr(&mut out, xid, GARBAGE_ARGS);
    }
    out
}

fn handle_mount3(
    xid: u32,
    proc_num: u32,
    rd: &mut XdrReader<'_>,
    vfs: &NfsVfs,
    out: &mut Vec<u8>,
) -> Result<(), ()> {
    match proc_num {
        0 | 3 | 4 => put_accept_hdr(out, xid, SUCCESS), // NULL / UMNT / UMNTALL
        1 => {
            let path = rd.opaque()?;
            put_accept_hdr(out, xid, SUCCESS);
            match vfs.path_to_fid(path) {
                Ok(fid) => {
                    put_u32(out, 0); // MNT3_OK
                    put_opaque(out, &vfs.fid_to_fh(fid));
                    put_u32s(out, &[2, 0, 1]); // AUTH_NULL, AUTH_UNIX
                }
                Err(_) => put_u32(out, 2), // MNT3ERR_NOENT
            }
        }
        2 => {
            put_accept_hdr(out, xid, SUCCESS);
            put_u32(out, 0);
        }
        5 => {
            put_accept_hdr(out, xid, SUCCESS);
            put_u32(out, 1);
            put_opaque(out, b"/");
            put_u32s(out, &[0, 0]);
        }
        _ => put_accept_hdr(out, xid, PROC_UNAVAIL),
    }
    Ok(())
}

fn handle_nfsacl3(
    xid: u32,
    proc_num: u32,
    rd: &mut XdrReader<'_>,
    vfs: &NfsVfs,
    out: &mut Vec<u8>,
) -> Result<(), ()> {
    match proc_num {
        0 => put_accept_hdr(out, xid, SUCCESS), // ACLPROC3_NULL
        1 => {
            // ACLPROC3_GETACL: Linux NFSv3 sets SB_POSIXACL and calls GETACL even on `noacl`
            // mounts for non-owner checks; return empty ACLs so Linux caches "no ACL".
            let (fh, req_mask) = (rd.opaque()?, rd.u32()?);
            put_accept_hdr(out, xid, SUCCESS);
            match vfs.fh_to_fid(fh).and_then(|fid| vfs.getattr(fid)) {
                Ok(a) => {
                    put_u32(out, 0);
                    put_post_op_attr(out, Some(&a));
                    put_u32s(out, &[req_mask & NFS_ACL_MASK, 0, 0, 0, 0]);
                }
                Err(e) => put_u32(out, e as u32),
            }
        }
        2 => {
            put_accept_hdr(out, xid, SUCCESS);
            put_u32(out, NfsErr::Rofs as u32);
        }
        _ => put_accept_hdr(out, xid, PROC_UNAVAIL),
    }
    Ok(())
}

fn handle_readdir(
    xid: u32,
    rd: &mut XdrReader<'_>,
    vfs: &NfsVfs,
    out: &mut Vec<u8>,
    plus: bool,
) -> Result<(), ()> {
    let (dir_fh, cookie, _verf) = (rd.opaque()?, rd.u64()?, rd.take::<8>()?);
    let dircount = rd.u32()?;
    let maxcount = if plus { rd.u32()? } else { dircount };
    put_accept_hdr(out, xid, SUCCESS);
    let Some(dir_fid) = decode_fh_or_stale(out, vfs, dir_fh) else {
        return Ok(());
    };
    let dir_attr = vfs.getattr(dir_fid).ok();
    let max_entries = ((dircount as usize) / 24).clamp(16, 4096);
    match vfs.readdir(dir_fid, cookie, max_entries, plus) {
        Ok((entries, all_fit)) => {
            let base_len = out.len();
            put_u32(out, 0);
            put_post_op_attr(out, dir_attr.as_ref());
            out.extend_from_slice(&[0u8; 8]); // cookieverf
            let (mut wrote, mut dir_used, mut truncated) = (0usize, 0usize, false);
            let max_b = (maxcount as usize).max(if plus { 512 } else { 256 });
            let dir_b = (dircount as usize).max(256);
            for ent in entries {
                let d_cost = 8 + 4 + ent.name.len().div_ceil(4) * 4 + 8;
                let total_cost = if plus {
                    4 + d_cost + if ent.attr.is_some() { 88 } else { 4 } + 24
                } else {
                    4 + d_cost
                };
                if wrote > 0 && ((plus && dir_used + d_cost > dir_b) || (out.len() - base_len) + total_cost + 8 > max_b) {
                    truncated = true;
                    break;
                }
                put_u32(out, 1);
                put_u64(out, ent.fileid);
                put_opaque(out, &ent.name);
                put_u64(out, ent.cookie);
                if plus {
                    put_post_op_attr(out, ent.attr.as_ref());
                    put_u32(out, 1);
                    put_opaque(out, &vfs.fid_to_fh(ent.fileid));
                    dir_used += d_cost;
                }
                wrote += 1;
            }
            put_u32s(out, &[0, u32::from(all_fit && !truncated)]);
        }
        Err(e) => put_nfs_err(out, e, dir_attr.as_ref()),
    }
    Ok(())
}

async fn handle_nfs3(
    xid: u32,
    proc_num: u32,
    rd: &mut XdrReader<'_>,
    vfs: &NfsVfs,
    cred: &RpcCred,
    out: &mut Vec<u8>,
) -> Result<(), ()> {
    match proc_num {
        0 => put_accept_hdr(out, xid, SUCCESS), // NULL
        1 => {
            let fh = rd.opaque()?;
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
            let (dir_fh, name) = (rd.opaque()?, rd.opaque()?);
            put_accept_hdr(out, xid, SUCCESS);
            let Some(dir_fid) = decode_fh_or_stale(out, vfs, dir_fh) else {
                return Ok(());
            };
            let dir_attr = vfs.getattr(dir_fid).ok();
            match vfs.lookup(dir_fid, name).and_then(|fid| Ok((fid, vfs.getattr(fid)?))) {
                Ok((fid, attr)) => {
                    put_u32(out, 0);
                    put_opaque(out, &vfs.fid_to_fh(fid));
                    put_post_op_attr(out, Some(&attr));
                    put_post_op_attr(out, dir_attr.as_ref());
                }
                Err(e) => put_nfs_err(out, e, dir_attr.as_ref()),
            }
        }
        4 => {
            let (fh, req_access) = (rd.opaque()?, rd.u32()?);
            put_accept_hdr(out, xid, SUCCESS);
            let Some(fid) = decode_fh_or_stale(out, vfs, fh) else {
                return Ok(());
            };
            match vfs.getattr(fid) {
                Ok(a) => {
                    let allowed = allowed_access(&a, cred);
                    put_u32(out, 0);
                    put_post_op_attr(out, Some(&a));
                    put_u32(out, req_access & allowed);
                }
                Err(e) => put_nfs_err(out, e, None),
            }
        }
        5 => {
            let fh = rd.opaque()?;
            put_accept_hdr(out, xid, SUCCESS);
            let Some(fid) = decode_fh_or_stale(out, vfs, fh) else {
                return Ok(());
            };
            let attr = vfs.getattr(fid).ok();
            match vfs.readlink(fid) {
                Ok(target) => {
                    put_u32(out, 0);
                    put_post_op_attr(out, attr.as_ref());
                    put_opaque(out, &target);
                }
                Err(e) => put_nfs_err(out, e, attr.as_ref()),
            }
        }
        6 => {
            let (fh, offset, count) = (rd.opaque()?, rd.u64()?, rd.u32()?);
            put_accept_hdr(out, xid, SUCCESS);
            let Some(fid) = decode_fh_or_stale(out, vfs, fh) else {
                return Ok(());
            };
            let attr = vfs.getattr(fid).ok();
            match vfs.read(fid, offset, count.min(MAX_RPC_RECORD_BYTES as u32 - 512)).await {
                Ok((bytes, eof)) => {
                    put_u32(out, 0);
                    put_post_op_attr(out, attr.as_ref());
                    put_u32s(out, &[bytes.len() as u32, u32::from(eof)]);
                    put_opaque(out, &bytes);
                }
                Err(e) => put_nfs_err(out, e, attr.as_ref()),
            }
        }
        16 | 17 => handle_readdir(xid, rd, vfs, out, proc_num == 17)?,
        18..=20 => {
            let fh = rd.opaque()?;
            put_accept_hdr(out, xid, SUCCESS);
            let attr = vfs.fh_to_fid(fh).and_then(|f| vfs.getattr(f)).ok();
            put_u32(out, 0);
            put_post_op_attr(out, attr.as_ref());
            match proc_num {
                18 => {
                    put_u64s(out, &[1u64 << 40, 0, 0, 10_000_000, 0, 0]);
                    put_u32(out, u32::MAX);
                }
                19 => {
                    put_u32s(out, &[1_048_576, 131_072, 4096, 65_536, 65_536, 4096, 65_536]);
                    put_u64(out, 1u64 << 40);
                    put_u32s(out, &[1, 0, 0x000b]);
                }
                _ => put_u32s(out, &[65_535, 4096, 1, 1, 0, 1]),
            }
        }
        2 | 7..=13 | 21 => put_u32s_rofs(xid, out, 2),
        14 => put_u32s_rofs(xid, out, 4), // RENAME: two wcc_data
        15 => {
            put_accept_hdr(out, xid, SUCCESS);
            put_u32s(out, &[NfsErr::Rofs as u32, 0, 0, 0]); // post_op_attr(None) + wcc_void
        }
        _ => put_accept_hdr(out, xid, PROC_UNAVAIL),
    }
    Ok(())
}

fn put_u32s_rofs(xid: u32, out: &mut Vec<u8>, zeros: usize) {
    put_accept_hdr(out, xid, SUCCESS);
    put_u32(out, NfsErr::Rofs as u32);
    for _ in 0..zeros {
        put_u32(out, 0);
    }
}
