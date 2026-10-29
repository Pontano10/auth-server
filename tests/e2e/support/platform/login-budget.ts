import { randomUUID } from "node:crypto";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";

const WINDOW_MS = 60_050;
const ORIGIN_LIMIT = 18;
const ACCOUNT_LIMIT = 9;
const workDirectory = process.env["AUTH_MONO_WORK_DIR"];
const budgetFile = workDirectory
  ? join(workDirectory, "playwright-login-budget.json")
  : undefined;

type BudgetState = {
  originTimes: number[];
  accountTimes: Record<string, number[]>;
};

const memoryState: BudgetState = { originTimes: [], accountTimes: {} };
let lockTail: Promise<void> = Promise.resolve();

function emptyState(): BudgetState {
  return { originTimes: [], accountTimes: {} };
}

function numericTimes(value: unknown): number[] {
  if (!Array.isArray(value)) return [];
  return value.filter(
    (timestamp): timestamp is number =>
      typeof timestamp === "number" && Number.isFinite(timestamp),
  );
}

async function loadState(): Promise<BudgetState> {
  if (!budgetFile) return memoryState;
  try {
    const parsed: unknown = JSON.parse(await readFile(budgetFile, "utf8"));
    if (!parsed || typeof parsed !== "object") return emptyState();
    const value = parsed as Partial<BudgetState>;
    const accountTimes: Record<string, number[]> = {};
    if (value.accountTimes && typeof value.accountTimes === "object") {
      for (const [account, timestamps] of Object.entries(value.accountTimes)) {
        accountTimes[account] = numericTimes(timestamps);
      }
    }
    return {
      originTimes: numericTimes(value.originTimes),
      accountTimes,
    };
  } catch {
    return emptyState();
  }
}

async function saveState(state: BudgetState): Promise<void> {
  if (!budgetFile) {
    memoryState.originTimes = state.originTimes;
    memoryState.accountTimes = state.accountTimes;
    return;
  }

  await mkdir(dirname(budgetFile), { recursive: true });
  const temporaryFile = `${budgetFile}.${randomUUID()}.tmp`;
  await writeFile(temporaryFile, JSON.stringify(state), "utf8");
  await rename(temporaryFile, budgetFile);
}

async function withBudgetLock<T>(action: () => Promise<T>): Promise<T> {
  const previous = lockTail;
  let release!: () => void;
  lockTail = new Promise<void>((resolve) => {
    release = resolve;
  });
  await previous;
  try {
    return await action();
  } finally {
    release();
  }
}

function prune(timestamps: number[], now: number): number[] {
  return timestamps
    .filter(
      (timestamp) => timestamp <= now + 1_000 && now - timestamp < WINDOW_MS,
    )
    .sort((left, right) => left - right);
}

function sleep(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

/** Reserves a login slot shared by all Playwright worker incarnations in one monorepo run. */
export async function waitForLoginBudget(username: string): Promise<void> {
  const account = username.trim().toLowerCase();
  for (;;) {
    const waitMs = await withBudgetLock(async () => {
      const now = Date.now();
      const state = await loadState();
      state.originTimes = prune(state.originTimes, now);
      for (const [key, timestamps] of Object.entries(state.accountTimes)) {
        const remaining = prune(timestamps, now);
        if (remaining.length) state.accountTimes[key] = remaining;
        else delete state.accountTimes[key];
      }

      const accountTimes = state.accountTimes[account] ?? [];
      const originBlocked = state.originTimes.length >= ORIGIN_LIMIT;
      const accountBlocked = accountTimes.length >= ACCOUNT_LIMIT;
      if (!originBlocked && !accountBlocked) {
        state.originTimes.push(now);
        state.accountTimes[account] = [...accountTimes, now];
        await saveState(state);
        return 0;
      }

      await saveState(state);
      const constrained = [
        ...(originBlocked ? [state.originTimes[0]!] : []),
        ...(accountBlocked ? [accountTimes[0]!] : []),
      ];
      return Math.max(1, Math.min(...constrained) + WINDOW_MS - now + 25);
    });

    if (waitMs === 0) return;
    await sleep(waitMs);
  }
}
