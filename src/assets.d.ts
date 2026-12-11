// Text assets (guest steps, the edge sidecar, helpers) are imported as strings, so they are
// embedded when sbxctl is compiled into a single binary.
declare module "*.sh" { const text: string; export default text }
declare module "*.py" { const text: string; export default text }
declare module "*.c" { const text: string; export default text }
declare module "*.swift" { const text: string; export default text }
declare module "*.md" { const text: string; export default text }
declare module "*.txt" { const text: string; export default text }
declare module "*.rs" { const text: string; export default text }
declare module "*.toml" { const text: string; export default text }
declare module "*/Cargo.lock" { const text: string; export default text }
