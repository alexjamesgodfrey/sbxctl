// Bun's file loader returns the path to the embedded resource in a standalone executable.
declare module "*.js" {
  const path: string
  export default path
}
declare module "*.woff2" {
  const path: string
  export default path
}
declare module "*.png" {
  const path: string
  export default path
}
declare module "*.css" {
  const path: string
  export default path
}
