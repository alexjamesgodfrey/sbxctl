# A person acts on AWS as their own role (aws.role_arn with {person}): the access key id their
# account signs with is a placeholder of their own, which the edge knows them by and re-signs with
# their role's credentials. Sourced by ssh's person.sh with $person and $home.
akid="AKIASBX$(printf 'sbx-aws-person:%s' "$person" | sha256sum | cut -c1-13 | tr 'a-f' 'A-F')"
echo "AWS_ACCESS_KEY_ID=$akid" >> "/run/sbx/ssh/people/$person.env.new"
grep -v '^AWS_ACCESS_KEY_ID=' "/run/sbx/ssh/people/$person.env" 2>/dev/null >> "/run/sbx/ssh/people/$person.env.new" || true
mv "/run/sbx/ssh/people/$person.env.new" "/run/sbx/ssh/people/$person.env"
