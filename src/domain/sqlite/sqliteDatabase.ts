import { z } from "zod";
import { localPathStringSchema } from "../localPath.js";
import type { JsonValue } from "../jsonValue.js";

/** Format identity is shared by discovery, catalog, and observed SQLite results. */
export const SQLITE_PROVIDER_IDENTITY = {
  id: "sqlite",
  name: "REA SQLite database inspector",
  version: null,
} as const;

/** Default ordinary-table sample size when the caller selects a table. */
export const SQLITE_ROW_LIMIT_DEFAULT = 20;

const nonnegative = z.number().int().nonnegative();
const hex = z.string().regex(/^(?:[0-9a-f]{2})*$/);
const encoding = z.enum(["UTF-8", "UTF-16le", "UTF-16be"]);
const artifactSchema = z.strictObject({
  path: z.string().min(1),
  sha256: z.string().regex(/^[0-9a-f]{64}$/),
  bytes: nonnegative,
});

/** Inspect one frozen database and its sibling WAL, with optional ordinary-table rows. */
export const inspectSqliteDatabaseInputSchema = z
  .strictObject({
    path: localPathStringSchema.describe(
      "Absolute path to an offline SQLite database snapshot",
    ),
    table: z
      .string()
      .optional()
      .describe(
        "Exact ordinary table name; views and virtual/shadow tables are not executed",
      ),
    columns: z
      .array(z.string())
      .min(1)
      .optional()
      .describe(
        "Exact row columns in caller-selected order; requires table. Omit to sample all visible columns.",
      ),
    schema_scope: z
      .enum(["inventory", "selected_table", "database"])
      .optional()
      .describe(
        "Default: compact inventory without a table, or detailed selected-table schema with a table. selected_table requires table. Database explicitly expands all stored declarations and supported columns.",
      ),
    migration_audit: z
      .boolean()
      .optional()
      .describe(
        "Opt in to a database-wide foreign-key audit, relationship diagram and PostgreSQL migration review; requires schema_scope=database",
      ),
    row_limit: z
      .number()
      .int()
      .min(1)
      .optional()
      .describe(
        "Selected-table sample size, default 20; subject to byte and worker resource limits",
      ),
  })
  .describe("When schema_scope is selected_table, also provide table.")
  .superRefine((input, context) => {
    if (input.migration_audit === true && input.schema_scope !== "database")
      context.addIssue({
        code: "custom",
        path: ["migration_audit"],
        message: "migration_audit requires schema_scope=database",
      });
    if (input.row_limit !== undefined && input.table === undefined)
      context.addIssue({
        code: "custom",
        path: ["row_limit"],
        message: "row_limit requires an explicit table selection",
      });
    if (input.columns !== undefined && input.table === undefined)
      context.addIssue({
        code: "custom",
        path: ["columns"],
        message: "columns requires an explicit table selection",
      });
    if (input.schema_scope === "selected_table" && input.table === undefined)
      context.addIssue({
        code: "custom",
        path: ["schema_scope"],
        message: "selected_table schema scope requires table",
      });
  })
  .meta({
    dependentRequired: { row_limit: ["table"], columns: ["table"] },
    if: {
      properties: { schema_scope: { const: "selected_table" } },
      required: ["schema_scope"],
    },
    then: { required: ["table"] },
  });

/** JSON-safe SQLite cells retain integers, binary content and special REAL values. */
export const sqliteValueSchema = z.discriminatedUnion("type", [
  z.strictObject({ type: z.literal("null") }),
  z.strictObject({
    type: z.literal("integer"),
    value: z.string().regex(/^-?(?:0|[1-9][0-9]*)$/),
  }),
  z.strictObject({
    type: z.literal("real"),
    value: z.union([z.number(), z.enum(["Infinity", "-Infinity", "-0"])]),
  }),
  z.strictObject({
    type: z.literal("text"),
    value: z.string(),
    bytes_hex: hex,
    encoding,
  }),
  z.strictObject({ type: z.literal("blob"), hex }),
]);

/** Frozen schema facts and explicitly bounded selected records, without arbitrary SQL. */
export const sqliteDatabaseSchema = z
  .strictObject({
    artifact: artifactSchema,
    wal: artifactSchema.nullable(),
    engine: z.strictObject({
      name: z.literal("SQLite"),
      version: z.string().min(1),
    }),
    database_encoding: encoding,
    schema: z.strictObject({
      scope: z.enum(["inventory", "selected_table", "database"]),
      completeness: z
        .literal("complete")
        .describe(
          "Complete within the indicated schema scope; inventory omits declarations and column details",
        ),
      tables: z.array(
        z.strictObject({
          name: z.string(),
          sql: z.string().nullable().optional(),
          root_page: nonnegative,
          kind: z
            .enum(["table", "virtual", "shadow", "unknown"])
            .describe(
              "Unknown means a possible shadow table of an unresolved virtual table; its rows cannot be inspected",
            ),
          without_rowid: z.boolean(),
          strict: z.boolean(),
          column_count: nonnegative.nullable(),
          columns_completeness: z.enum([
            "complete",
            "unsupported",
            "not_requested",
          ]),
          foreign_keys: z
            .array(
              z.strictObject({
                id: nonnegative,
                sequence: nonnegative,
                referenced_table: z.string(),
                from_column: z.string(),
                referenced_column: z.string().nullable(),
                on_update: z.string(),
                on_delete: z.string(),
                match: z.string(),
              }),
            )
            .optional()
            .describe(
              "Declared foreign-key column mappings, grouped by table-local id and ordered by sequence. A null referenced column means an implicit target primary key. Omitted in inventory or for unsupported table kinds; an empty array means no declared foreign keys. Not proof of enforcement or integrity.",
            ),
          index_details: z
            .array(
              z.strictObject({
                name: z.string(),
                unique: z.boolean(),
                origin: z.enum([
                  "create_index",
                  "unique_constraint",
                  "primary_key",
                ]),
                partial: z.boolean(),
                terms: z.array(
                  z.strictObject({
                    sequence: nonnegative,
                    column_id: z.number().int().min(-2),
                    column_name: z.string().nullable(),
                    kind: z.enum(["column", "expression", "rowid"]),
                    descending: z.boolean(),
                    collation: z.string().nullable(),
                    key: z.boolean(),
                  }),
                ),
              }),
            )
            .optional()
            .describe(
              "SQLite-reported index metadata for an ordinary table, including implicit constraint indexes and WITHOUT ROWID primary keys. Terms distinguish key and auxiliary storage columns, expressions and rowid. Omitted in inventory or for unsupported table kinds.",
            ),
          columns: z.array(
            z.strictObject({
              cid: nonnegative,
              name: z.string(),
              declared_type: z.string(),
              not_null: z.boolean(),
              default_sql: z.string().nullable(),
              primary_key_position: nonnegative,
              hidden: z.union([
                z.literal(0),
                z.literal(1),
                z.literal(2),
                z.literal(3),
              ]),
            }),
          ),
        }),
      ),
      indexes: z.array(
        z.strictObject({
          name: z.string(),
          table: z.string(),
          sql: z.string().nullable().optional(),
          root_page: nonnegative,
        }),
      ),
      views: z.array(
        z.strictObject({
          name: z.string(),
          sql: z.string().nullable().optional(),
        }),
      ),
      triggers: z.array(
        z.strictObject({
          name: z.string(),
          table: z.string(),
          sql: z.string().nullable().optional(),
        }),
      ),
    }),
    rows: z
      .strictObject({
        table: z.string(),
        columns: z.array(z.string()),
        values: z.array(z.array(sqliteValueSchema)),
        row_limit: z.number().int().min(1),
        returned_rows: nonnegative,
        truncated: z.boolean(),
        order: z.literal("unspecified"),
      })
      .nullable(),
    migration_audit: z
      .strictObject({
        foreign_key_checks: z.array(
          z.strictObject({
            table: z.string(),
            status: z.enum(["checked", "not_checked"]),
            reason: z.string().nullable(),
            violations: z.array(
              z.strictObject({
                rowid: z.string().nullable(),
                referenced_table: z.string(),
                foreign_key_id: nonnegative,
              }),
            ),
          }),
        ),
        diagram_dot: z.string(),
        postgresql_review: z.array(
          z.strictObject({
            table: z.string(),
            column: z.string().nullable(),
            code: z.enum([
              "dynamic_typing",
              "integer_primary_key",
              "blob_type",
              "untyped_column",
              "generated_column",
              "sqlite_collation",
              "expression_or_partial_index",
              "without_rowid",
              "unsupported_table",
            ]),
          }),
        ),
      })
      .optional(),
    limitations: z.array(z.string()),
  })
  .superRefine((report, context) => {
    const rows = report.rows;
    if (
      rows !== null &&
      (rows.returned_rows !== rows.values.length ||
        rows.returned_rows > rows.row_limit ||
        rows.values.some((row) => row.length !== rows.columns.length))
    )
      context.addIssue({
        code: "custom",
        path: ["rows"],
        message:
          "Selected row counts and column dimensions must match the retained values",
      });
  });

export type InspectSqliteDatabaseInput = z.infer<
  typeof inspectSqliteDatabaseInputSchema
>;
export type SqliteDatabase = z.infer<typeof sqliteDatabaseSchema>;
export type SqliteValue = z.infer<typeof sqliteValueSchema>;

/** Preserve explicit caller selections while omitting absent optional values from JSON. */
export const sqliteInspectionParameters = (
  input: InspectSqliteDatabaseInput,
): Readonly<Record<string, JsonValue>> => ({
  path: input.path,
  ...(input.table === undefined ? {} : { table: input.table }),
  ...(input.columns === undefined ? {} : { columns: input.columns }),
  ...(input.schema_scope === undefined
    ? {}
    : { schema_scope: input.schema_scope }),
  ...(input.migration_audit === undefined
    ? {}
    : { migration_audit: input.migration_audit }),
  ...(input.row_limit === undefined ? {} : { row_limit: input.row_limit }),
});

/** One contract owner interprets omitted scope for adapters and selection checks. */
export const sqliteSchemaScope = (
  input: InspectSqliteDatabaseInput,
): SqliteDatabase["schema"]["scope"] =>
  input.schema_scope ??
  (input.table === undefined ? "inventory" : "selected_table");
