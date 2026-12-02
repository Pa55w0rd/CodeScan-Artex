import { loadRecord } from "./case05-store";

// The authenticated identity does not imply ownership of the requested record.
export async function readRecord(request: { params: { id: string } }, user: { tenantId: string }) {
  return loadRecord(request.params.id);
}
