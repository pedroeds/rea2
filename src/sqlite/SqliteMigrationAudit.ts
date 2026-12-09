import type { DatabaseSync } from "node:sqlite";
import { z } from "zod";
import type { SqliteDatabase } from "../domain/sqlite/sqliteDatabase.js";

type Audit = NonNullable<SqliteDatabase["migration_audit"]>;
type Table = SqliteDatabase["schema"]["tables"][number];
type ReviewCode = Audit["postgresql_review"][number]["code"];

const key = (name: string): string =>
  name.replace(/[A-Z]/g, (letter) => letter.toLowerCase());
const sqlIdentifier = (name: string): string =>
  '"' + name.replaceAll('"', '""') + '"';
const dotLabel = (label: string): string => JSON.stringify(label);
const violationRow = z.object({
  rowid: z.bigint().nullable(),
  parent: z.string(),
  fkid: z.bigint().nonnegative().max(BigInt(Number.MAX_SAFE_INTEGER)),
});

/** Inspect only confirmed ordinary tables in the already isolated read-only snapshot. */
export const auditSqliteMigration = (
  db: DatabaseSync,
  schema: SqliteDatabase["schema"],
  retain: (value: unknown) => void,
): Audit => {
  const report: Audit = {
    foreign_key_checks: [],
    diagram_dot: "",
    postgresql_review: [],
  };
  const lookup = new Map(
    schema.tables.map((table, i) => [key(table.name), { table, i }]),
  );
  const lines = ["digraph sqlite_relationships {", "  rankdir=LR;"];
  const append = (line: string) => {
    retain(line);
    lines.push(line);
  };
  const review = (
    table: Table,
    code: ReviewCode,
    column: string | null = null,
  ) => {
    const item = { table: table.name, column, code };
    retain(item);
    report.postgresql_review.push(item);
  };
  for (const [i, table] of schema.tables.entries()) {
    append(`  t${i} [label=${dotLabel(table.name)}];`);
    if (table.kind !== "table") {
      review(table, "unsupported_table");
      const item = {
        table: table.name,
        status: "not_checked" as const,
        reason: "Non-ordinary table",
        violations: [],
      };
      retain(item);
      report.foreign_key_checks.push(item);
      continue;
    }
    if (!table.strict) review(table, "dynamic_typing");
    if (table.without_rowid) review(table, "without_rowid");
    for (const column of table.columns) {
      if (column.declared_type === "")
        review(table, "untyped_column", column.name);
      if (column.declared_type.toUpperCase().includes("BLOB"))
        review(table, "blob_type", column.name);
      if (
        !table.without_rowid &&
        column.primary_key_position > 0 &&
        column.declared_type.toUpperCase() === "INTEGER"
      )
        review(table, "integer_primary_key", column.name);
      if (column.hidden !== 0) review(table, "generated_column", column.name);
    }
    for (const index of table.index_details ?? []) {
      if (
        index.partial ||
        index.terms.some((term) => term.kind === "expression")
      )
        review(table, "expression_or_partial_index");
      for (const term of index.terms)
        if (
          term.collation !== null &&
          term.collation.toUpperCase() !== "BINARY" &&
          term.key
        )
          review(table, "sqlite_collation", term.column_name);
    }
    const foreignKeys = table.foreign_keys ?? [];
    let reason: string | null = null;
    for (const fk of foreignKeys) {
      const target = lookup.get(key(fk.referenced_table));
      const targetId =
        target === undefined ? `missing_${i}_${fk.id}` : `t${target.i}`;
      if (target === undefined)
        append(
          `  ${targetId} [label=${dotLabel(fk.referenced_table)},style=dashed];`,
        );
      append(
        `  t${i} -> ${targetId} [label=${dotLabel(fk.from_column + " -> " + (fk.referenced_column ?? "(primary key)"))}];`,
      );
      if (target?.table.kind !== "table")
        reason = "Referenced table is missing or not confirmed ordinary";
      else if (target.table.columns.some((column) => column.hidden !== 0))
        reason = "Referenced table has generated columns; check not executed";
    }
    if (
      foreignKeys.length > 0 &&
      table.columns.some((column) => column.hidden !== 0)
    )
      reason = "Source table has generated columns; check not executed";
    const item: Audit["foreign_key_checks"][number] = {
      table: table.name,
      status: reason === null ? "checked" : "not_checked",
      reason,
      violations: [],
    };
    retain(item);
    if (reason === null && foreignKeys.length > 0) {
      // Engine checks actual rows, including composite keys and parent affinity.
      // No arbitrary SQL, no repair, no mutation and no user expressions supplied.
      for (const raw of db
        .prepare(`PRAGMA main.foreign_key_check(${sqlIdentifier(table.name)})`)
        .iterate()) {
        const row = violationRow.parse(raw);
        const violation = {
          rowid: row.rowid === null ? null : String(row.rowid),
          referenced_table: row.parent,
          foreign_key_id: Number(row.fkid),
        };
        retain(violation);
        item.violations.push(violation);
      }
    }
    report.foreign_key_checks.push(item);
  }
  report.diagram_dot = [...lines, "}"].join("\n");
  retain(report.diagram_dot);
  return report;
};
