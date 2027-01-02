import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { NOTIFY_SHUTDOWN_GRACE_MS } from "../../../src/cli/run.js";
import {
  buildNotification,
  DEFAULT_MAX_NOTIFICATIONS_IN_FLIGHT,
  MAX_NOTIFIED_ARGS_LENGTH,
  MAX_NOTIFIED_VALUE_LENGTH,
} from "../../../src/notify/index.js";
import type { Approval } from "../../../src/store/index.js";

const read = (path: string): string =>
  readFileSync(fileURLToPath(new URL(`../../../${path}`, import.meta.url)), "utf8");
const CONFIGURATION = read("docs/configuration.md");
const COMMANDS = read("docs/commands.md");
const LIMITATIONS = read("docs/limitations.md");
// The last section of the configuration reference.
const section = CONFIGURATION.slice(CONFIGURATION.indexOf("\n## Telling approvers\n"));
const flat = section.replace(/\s+/g, " ");

const APPROVAL: Approval = {
  id: "00000000-0000-4000-8000-000000000011",
  createdAt: new Date("2026-12-31T12:00:00.000Z"),
  expiresAt: new Date("2026-12-31T12:15:00.000Z"),
  status: "pending",
  actor: "<actor>",
  upstream: "<upstream>",
  tool: "<tool>",
  fingerprint: "f".repeat(64),
  argsRedacted: {},
  argsTruncated: false,
  ruleId: "<rule id>",
  policyHash: "a".repeat(64),
  reason: null,
  allowedApprovers: null,
  decidedBy: null,
  decidedAt: null,
  decisionNote: null,
  grantExpiresAt: null,
  consumedAt: null,
  consumedByInstance: null,
};

describe("the configuration reference on telling approvers", () => {
  it("has the section, and the command reference sends the reader there", () => {
    expect(CONFIGURATION).toContain("\n## Telling approvers\n");
    expect(section.slice(1)).not.toMatch(/\n## /);
    expect(COMMANDS).toContain("(configuration.md#telling-approvers)");
    expect(CONFIGURATION).not.toContain("still to come");
  });

  it("shows the line of text the slack format sends", () => {
    const built = buildNotification(APPROVAL, {
      format: "slack",
      uiBaseUrl: "http://127.0.0.1:8787",
      includeArgs: false,
    }) as { text: string };
    // The reference names the parts where the notification has their values.
    const shown = built.text
      .replaceAll("&lt;", "<")
      .replaceAll("&gt;", ">")
      .replace(
        "http://127.0.0.1:8787/approvals/00000000-0000-4000-8000-000000000011",
        "<ui_base_url>/approvals/<id>",
      );
    expect(section).toContain(`\n  ${shown}\n`);
  });

  it("names every field of the json format", () => {
    const built = buildNotification(APPROVAL, {
      format: "json",
      uiBaseUrl: "http://127.0.0.1:8787",
      includeArgs: true,
    });
    for (const field of Object.keys(built)) {
      expect(flat).toContain(`\`${field}\``);
    }
  });

  it("gives the limits the code has", () => {
    expect(MAX_NOTIFIED_VALUE_LENGTH).toBe(256);
    expect(flat).toContain("A value longer than 256 characters is cut");
    expect(MAX_NOTIFIED_ARGS_LENGTH).toBe(3000);
    expect(flat).toContain("at most 3,000 characters of it");
    expect(DEFAULT_MAX_NOTIFICATIONS_IN_FLIGHT).toBe(100);
    expect(flat).toContain("At most 100 notifications are on their way at once");
    expect(NOTIFY_SHUTDOWN_GRACE_MS).toBe(3000);
    expect(flat).toContain("notifications still on their way get up to three seconds");
  });

  it("names the settings with their defaults, and the reasons a warning gives", () => {
    for (const line of [
      "webhook_url: ${CHAPERONE_WEBHOOK_URL}",
      "format: slack",
      "ui_base_url: http://127.0.0.1:8787",
      "include_args: false",
      "timeout_ms: 3000",
    ]) {
      expect(section).toContain(`    ${line}`);
    }
    expect(flat).toContain(
      "`approval notification not delivered`, with the id of the approval and `timeout`, " +
        "`status`, `network` or `busy` as the reason",
    );
  });
});

describe("the limitations on notifications", () => {
  it("have a section of their own, and nothing says notifications are missing", () => {
    expect(LIMITATIONS).toContain("\n## Notifications\n");
    expect(LIMITATIONS).not.toContain("Notifications about new approvals");
    expect(LIMITATIONS).not.toContain("**Nobody is told that an approval is waiting.**");
    expect(LIMITATIONS.replace(/\s+/g, " ")).toContain(
      "At most 100 notifications are on their way at once",
    );
  });
});
