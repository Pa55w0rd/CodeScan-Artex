declare const database: { record: { findFirst(input: unknown): Promise<unknown> } };

export function loadTenantRecord(id: string, tenantId: string) {
  return database.record.findFirst({ where: { id, tenantId } });
}
