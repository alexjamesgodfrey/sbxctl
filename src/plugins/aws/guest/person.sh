# A role per person (aws.role_arn with {person}) is the sandbox's maker's only: everyone in a
# sandbox has sudo, so nothing tells people apart there. The account of anyone else let in signs
# AWS requests with the visitor placeholder, which the edge refuses, saying their own role is for
# sandboxes of their own. Sourced by ssh's person.sh with $person and $home.
if [ "$person" != "${SBX_AWS_OWNER:-}" ]; then
  echo "AWS_ACCESS_KEY_ID=AKIASBXVISITOR000000" >> "/run/sbx/ssh/people/$person.env.new"
  grep -v '^AWS_ACCESS_KEY_ID=' "/run/sbx/ssh/people/$person.env" 2>/dev/null >> "/run/sbx/ssh/people/$person.env.new" || true
  mv "/run/sbx/ssh/people/$person.env.new" "/run/sbx/ssh/people/$person.env"
fi
