import { loadTenantRecord } from "./case06-store";

export async function readTenantRecord(request: { params: { id: string } }, authenticatedUser: { tenantId: string }) {
  return loadTenantRecord(request.params.id, authenticatedUser.tenantId);
}
