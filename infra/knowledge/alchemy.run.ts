/**
 * The recommended AWS setup for sbxctl's knowledge store on S3, as an Alchemy stack.
 *
 * It makes, once per AWS account, what `[knowledge] backend = "s3"` expects to find and never
 * makes itself: a private, versioned bucket, and an IAM policy for the people who use it. With
 * that policy a person reads everything in the bucket (what a team knows is for the team to
 * search) and writes only under their own name, in any repo:
 *
 *   v1/repos/<owner>/<name>/people/<person>/...
 *
 * `<person>` is the value of the tag `sbx-person` on the IAM user or role they sign in with,
 * which is their GitHub name: what sbx calls them in the store (`[knowledge] person`, by
 * default the name `gh` is signed in with).
 *
 *   bun alchemy deploy --stage sbx
 *
 * sbxctl itself does not depend on Alchemy, and no sandbox is ever given access to the bucket:
 * sbx on a person's machine reads sessions out of sandboxes and writes them here.
 */
import * as AWS from "@alchemy.run/aws"
import * as Alchemy from "alchemy"
import * as Config from "effect/Config"
import * as Effect from "effect/Effect"

/** `[knowledge] bucket`. Default: sbx-knowledge-<account id>, since bucket names are global. */
const BUCKET = Config.String("SBX_KNOWLEDGE_BUCKET").pipe(Config.withDefault(""))
/** The tag on a person's IAM user or role that says who they are in the store. */
const PERSON_TAG = "sbx-person"

export default Alchemy.Stack(
  "sbx-knowledge",
  { providers: AWS.providers(), state: AWS.state({ name: "sbx" }) },
  Effect.gen(function* () {
    const { accountId, region } = yield* AWS.AWSEnvironment.current
    const bucketName = (yield* BUCKET) || `sbx-knowledge-${accountId}`
    // The name is known before the bucket is made, so the policy can be written with it.
    const bucketArn = `arn:aws:s3:::${bucketName}`

    const bucket = yield* AWS.S3.Bucket("Knowledge", {
      bucketName,
      // What was written stays readable when it is written over: a session's index is one
      // object per sandbox, replaced on every sync.
      versioning: "Enabled",
      encryption: { sseAlgorithm: "AES256", bucketKeyEnabled: true },
      publicAccessBlock: { blockPublicAcls: true, ignorePublicAcls: true, blockPublicPolicy: true, restrictPublicBuckets: true },
      objectOwnership: "BucketOwnerEnforced",
      tags: { "sbxctl.dev/knowledge": "v1" },
    })

    const policy = yield* AWS.IAM.Policy("UsersPolicy", {
      policyName: "sbx-knowledge-users",
      description: "sbxctl's knowledge store: read all of it, write under your own name (the tag sbx-person)",
      policyDocument: {
        Version: "2012-10-17",
        Statement: [
          { Effect: "Allow", Action: ["s3:ListBucket", "s3:GetBucketLocation"], Resource: [bucketArn] },
          { Effect: "Allow", Action: ["s3:GetObject"], Resource: [`${bucketArn}/v1/*`] },
          // Under any repo, only one's own folder. Someone without the tag can write nowhere.
          { Effect: "Allow", Action: ["s3:PutObject"], Resource: [`${bucketArn}/v1/repos/*/*/people/\${aws:PrincipalTag/${PERSON_TAG}}/*`] },
        ],
      },
    })

    return {
      /** Paste into `[profiles.P.knowledge]`. */
      profile: { backend: "s3", bucket: bucket.bucketName, region },
      /** Attach to each person's IAM user or role, and tag it: sbx-person = their GitHub name. */
      usersPolicy: policy.policyArn,
      personTag: PERSON_TAG,
    }
  }),
)
