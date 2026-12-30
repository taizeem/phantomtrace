import { afterEach, expect, test, vi } from "vitest";
import { get, recordsPath } from "./api";

afterEach(() => vi.unstubAllGlobals());

test("builds record queries and escapes the case name", () => {
  expect(recordsPath("a/b?c", "all", 0)).toBe(
    "/api/cases/a%2Fb%3Fc/records?after=0&limit=25",
  );
  expect(recordsPath("demo", "alert", 50)).toContain("after=50&limit=25&kind=alert");
});

test("sends the token in a header, never in the URL", async () => {
  const fake = vi.fn(async () => new Response("[]"));
  vi.stubGlobal("fetch", fake);

  await get("/api/cases", "secret");

  expect(fake).toHaveBeenCalledWith(
    "http://127.0.0.1:8080/api/cases",
    expect.objectContaining({ headers: { Authorization: "Bearer secret" } }),
  );
});

test("explains a rejected token", async () => {
  vi.stubGlobal("fetch", async () => new Response("", { status: 401 }));

  await expect(get("/api/cases", "wrong")).rejects.toThrow("rejected the token");
});