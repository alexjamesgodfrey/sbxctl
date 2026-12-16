# A person acts on GitHub as themselves: git and gh in their account send their own placeholder,
# which the edge swaps for their token. Sourced by ssh's person.sh with $person and $home.
git config --file "$home/.gitconfig" --replace-all 'credential.https://github.com.helper' \
  "!f() { test \"\$1\" = get && printf 'username=x-access-token\npassword=sbx-gh-%s\n' '$person'; }; f"
chown "$person:$person" "$home/.gitconfig" && chmod 644 "$home/.gitconfig"
echo "GH_TOKEN=sbx-gh-$person" >> "/run/sbx/ssh/people/$person.env.new"
grep -v '^GH_TOKEN=' "/run/sbx/ssh/people/$person.env" 2>/dev/null >> "/run/sbx/ssh/people/$person.env.new" || true
mv "/run/sbx/ssh/people/$person.env.new" "/run/sbx/ssh/people/$person.env"
