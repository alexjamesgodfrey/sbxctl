# Ensure /work and repos cloned during boot are readable and writable by group sbx,
# repairing any prior 0700 / ACL mask::--- entries from older boots.
mkdir -p /work
_need_share=0
if [ ! -e /var/lib/sbx/ssh-work-shared ]; then
  _need_share=1
elif [ ! -e /var/lib/sbx/ssh-work-shared-v2 ]; then
  for _dir in "${SBX_WORKDIR:-}" /work/*; do
    [ -d "$_dir" ] || continue
    _info=$(stat -c '%G %A' "$_dir" 2>/dev/null || true)
    _grp=${_info%% *}
    _perm=${_info#* }
    if [ "$_grp" != "sbx" ]; then
      _need_share=1
      break
    fi
    case "${_perm:4:3}" in
      r*s|r*x) ;;
      *) _need_share=1; break ;;
    esac
  done
fi
if [ "$_need_share" = 1 ]; then
  state "sharing /work"
  chgrp -R sbx /work 2>/dev/null || true
  chmod -R g+rwX /work 2>/dev/null || true
  find /work -type d -exec chmod g+s {} + 2>/dev/null || true
  setfacl -R -m g:sbx:rwX -m m::rwX -m d:g:sbx:rwX /work 2>/dev/null || echo "[sbx] warning: no ACLs on /work; files made later by root may need sudo to change"
fi
touch /var/lib/sbx/ssh-work-shared-v2 /var/lib/sbx/ssh-work-shared
