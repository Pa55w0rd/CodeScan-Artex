declare const database: { record: { findUnique(input: unknown): Promise<unknown> } };

export function loadRecord(id: string) {
  return database.record.findUnique({ where: { id } });
}
