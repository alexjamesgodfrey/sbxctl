# AWS is no longer enabled: AWS hostnames resolve normally again.
sed -i '/# sbx-edge$/d' /etc/hosts 2>/dev/null || true
rm -f /run/sbx/nss
