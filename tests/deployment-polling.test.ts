import { test } from "node:test";
import assert from "node:assert/strict";

// Dynamic import keeps the test-first baseline compilable before the controller exists.
const controller = () => import("../src/polling.js" as string);

test("idle polling backs off gradually to 5 seconds, work returns it to 500ms", async (t) => {
  const { PollBackoff } = await controller();
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const poller = new PollBackoff();
  const intervals = [];
  for (let i = 0; i < 12; i++) {
    const waiting = poller.wait(false);
    intervals.push(poller.delayMs);
    t.mock.timers.tick(poller.delayMs);
    await waiting;
  }
  assert.deepEqual(
    intervals,
    [1000, 1500, 2000, 2500, 3000, 3500, 4000, 4500, 5000, 5000, 5000, 5000],
  );
  const work = poller.wait(true);
  assert.equal(poller.delayMs, 500);
  t.mock.timers.tick(500);
  await work;
});

test("link wake interrupts an idle wait and remembers a wake during active work", async (t) => {
  const { PollBackoff } = await controller();
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const poller = new PollBackoff();
  const waiting = poller.wait(false);
  poller.wake();
  await waiting;
  assert.equal(poller.delayMs, 500);
  // Wake arrives while a scan is running, before the poller starts waiting.
  poller.wake();
  await poller.wait(false);
  assert.equal(poller.delayMs, 500);
});
