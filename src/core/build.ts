/**
 * What this sbxctl was built as. A release is one compiled file (`bun build --compile`, see
 * scripts/release.ts), with the commit it was built from given to it as SBXCTL_BUILD_COMMIT; a
 * checkout run by Bun has neither, and git says its commit.
 */
declare const SBXCTL_BUILD_COMMIT: string | undefined

/** The commit a release was built from. Undefined in a checkout. */
export const BUILD_COMMIT: string | undefined = typeof SBXCTL_BUILD_COMMIT === "string" && SBXCTL_BUILD_COMMIT ? SBXCTL_BUILD_COMMIT : undefined

/** True when this is a compiled file, whose own sources are inside it and not on disk. */
export const COMPILED = import.meta.dir.startsWith("/$bunfs") || /^[A-Z]:\\~BUN\\/.test(import.meta.dir)
