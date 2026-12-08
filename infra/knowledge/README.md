# The recommended AWS setup for the knowledge store on S3

sbxctl's knowledge store keeps what should outlast a sandbox, sessions first, by repo and by
person. With `[knowledge] backend = "s3"` it is a bucket a team shares. sbxctl never makes the
bucket. This is that part: an [Alchemy](https://alchemy.run) stack that makes it once per AWS
account. sbxctl does not depend on it: a bucket made any other way works too, and
[what the store expects](#what-the-store-expects) is the whole contract.

Written against Alchemy 2.0.0-beta.88, which is a beta: expect to adjust it when Alchemy changes.

## Deploy

You need Bun, AWS credentials that can make a bucket and an IAM policy, and a region
(`AWS_REGION`, or your AWS profile's).

```sh
bun install
bun alchemy plan --stage sbx       # what it would make
bun alchemy deploy --stage sbx     # under a minute
```

Its state is kept in sbx's own Alchemy table, `alchemy-state-sbx`, with the cluster stack's. If you
deployed this before that table existed, move the stage first, as
[the cluster stack's README](../nitro/README.md#deploy) says, with `--stack sbx-knowledge`.

| Input | Default | |
| --- | --- | --- |
| `SBX_KNOWLEDGE_BUCKET` | `sbx-knowledge-<account id>` | `[knowledge] bucket` |

Then, for each person: attach the policy it prints (`usersPolicy`) to the IAM user or role they
sign in with, and tag that user or role with who they are in the store, their GitHub name:

```sh
aws iam attach-user-policy --user-name sam --policy-arn arn:aws:iam::123456789012:policy/sbx-knowledge-users
aws iam tag-user --user-name sam --tags Key=sbx-person,Value=sam-on-github
```

(For a role: `attach-role-policy` and `tag-role`. With IAM Identity Center, pass the name as a
session tag, or give each person a role of their own.) And give the profile the bucket:

```toml
[profiles.work.knowledge]
backend = "s3"
bucket = "sbx-knowledge-123456789012"
region = "us-west-2"

[profiles.work.sessions]
enabled = true
```

```sh
sbx doctor -p work
```

## What it makes

- A bucket: private, encrypted, versioned (an index is one object per sandbox, replaced on every
  sync; versions keep what was written over).
- The IAM policy `sbx-knowledge-users`: list the bucket, read everything under `v1/`, and write only
  under `v1/repos/<owner>/<name>/people/<person>/`, where `<person>` is the tag `sbx-person` of
  whoever is signed in. Someone without the tag can read and cannot write.

It costs what S3 costs for a few megabytes of text: cents a month.

What this does and does not keep apart: nobody can change or delete another person's sessions
with this policy; everybody who has it can read all of them. That is deliberate, so that a team
can search what the team has done. Sessions that should not be shared belong in a bucket of
one's own, or in the default store, a directory on one's machine.

No sandbox is given access to the bucket. sbx on a person's machine reads sessions out of their
sandboxes and writes them here, and hands a sandbox the sessions of its repo as plain files.

## Remove

```sh
bun alchemy destroy --stage sbx
```

The bucket must be empty first: what is in it is sbx's data, not the stack's.

## What the store expects

For a bucket set up another way, this is all of it: a bucket the person can list
(`s3:ListBucket`), read under `v1/` (`s3:GetObject`) and write under their own
`v1/repos/*/*/people/<person>/` (`s3:PutObject`), reached with whatever sign-in the `aws` CLI
finds (`sbx config aws-profile NAME` names another for every profile, `[knowledge] aws_profile`
for one).
