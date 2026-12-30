import { expect, test } from "vitest";
import { empty, reduce } from "./live";

test("keeps only the newest 200 alerts", () => {
  let state = empty;
  for (let i = 0; i < 250; i++) {
    const data = { time: "", severity: "low", title: `${i}`, source: "a", target: "b" };
    state = reduce(state, { type: "alert", data });
  }
  expect(state.alerts).toHaveLength(200);
  expect(state.alerts[0].title).toBe("249");
});