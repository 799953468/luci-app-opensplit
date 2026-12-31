import type { LuciBridge, OpenSplitClient } from "../types/opensplit";
import { createLuciClient } from "./luciClient";
import { createMockClient } from "./mockClient";

export function createClient(bridge?: LuciBridge): OpenSplitClient {
  if (bridge) {
    return createLuciClient(bridge);
  }
  return createMockClient();
}
