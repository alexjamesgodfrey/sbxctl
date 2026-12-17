import { expect, test } from "bun:test"
import { edgeNoProxy } from "../src/providers/nitro/cluster.ts"

test("the names an edge intercepts are reached directly, never through the allowlist's proxy", () => {
  expect(edgeNoProxy("!.eks.amazonaws.com,amazonaws.com,.pages.example.com,*.compute.example.com, api.example.com ,")).toEqual([
    "amazonaws.com",
    "pages.example.com",
    "compute.example.com",
    "api.example.com",
  ])
  expect(edgeNoProxy(undefined)).toEqual([])
  expect(edgeNoProxy("")).toEqual([])
})
