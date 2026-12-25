/**
 * The scenarios that attack cases can name.
 */
import {
  clientStopsReading,
  clientUnterminatedStream,
  upstreamOversizedLine,
  upstreamUnterminatedStream,
} from "./resources.ts";
import type { Scenario } from "./types.ts";

export const SCENARIOS: Readonly<Record<string, Scenario>> = {
  "client-stops-reading": clientStopsReading,
  "client-unterminated-stream": clientUnterminatedStream,
  "upstream-oversized-line": upstreamOversizedLine,
  "upstream-unterminated-stream": upstreamUnterminatedStream,
};
