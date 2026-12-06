# Rex's sessions and panes are one sandbox's: a sandbox made from the image starts with none, and
# gets its first-boot layout.
rm -rf /var/lib/rex
rm -f /var/lib/sbx/welcomed /var/lib/sbx/welcomed-rex /var/lib/sbx/rex-agent-panes
exit 0
