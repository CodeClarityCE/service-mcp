import { type McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { type OpenVexStatement } from "../codeclarity";
import { ReadOnlyTool } from "./tool";

/** What a VEX statement says of a vulnerable package version. */
export const VexStatus = {
  Affected: "affected",
  NotAffected: "not_affected",
} as const;
export type VexStatus = (typeof VexStatus)[keyof typeof VexStatus];

const statementSchema = z.object({
  vulnerability: z.string().describe("such as CVE-2021-44906"),
  aliases: z.array(z.string()).describe("other ids of the vulnerability"),
  package: z
    .string()
    .describe("the package version, as a purl such as pkg:npm/minimist@1.2.5"),
  status: z
    .string()
    .describe(
      "affected, or not_affected when an exception of the organization says so",
    ),
  justification: z
    .string()
    .nullable()
    .describe(
      "why it is not affected, such as vulnerable_code_not_in_execute_path",
    ),
  impact_statement: z
    .string()
    .nullable()
    .describe(
      "the statement of the exception that covers it, or null when none does",
    ),
  action_statement: z
    .string()
    .nullable()
    .describe(
      "what to do: the upgrade that fixes it, or until when its risk is accepted",
    ),
});
type StatementSummary = z.infer<typeof statementSchema>;

/** get_vex: summarizes a project's VEX document, the statements an exception covers first. */
export class GetVexTool extends ReadOnlyTool {
  /**
   * Registers get_vex on a server
   *
   * @param server The server to register the tool on
   */
  register(server: McpServer): void {
    server.registerTool(
      "get_vex",
      {
        description:
          "Summarize a project's VEX document: for each vulnerable package version, whether the project is affected, and the statement of the exception that covers it, if any. Use it to say why a finding is hidden or accepted. The statements an exception covers come first, up to limit. By default reads the analysis the instance exports for the project.",
        inputSchema: z.object({
          project_id: z
            .string()
            .describe("the project's id, from list_projects"),
          analysis_id: z
            .string()
            .optional()
            .describe(
              "one of the project's analyses, from list_analyses; by default the one the instance exports",
            ),
          status: z
            .enum(Object.values(VexStatus))
            .optional()
            .describe("only the statements of this status"),
          ...ReadOnlyTool.limitInput,
        }),
        outputSchema: z.object({
          author: z.string().describe("who issued the document"),
          timestamp: z.string().describe("when the document was issued"),
          total: z
            .number()
            .describe("how many statements match status, before limit"),
          counts: z
            .object({ affected: z.number(), not_affected: z.number() })
            .describe("how many statements the document has of each status"),
          statements: z.array(statementSchema),
          ...ReadOnlyTool.truncatedOutput,
        }),
        annotations: this.annotations("Get VEX"),
      },
      async ({ project_id, analysis_id, status, limit }) => {
        const document = await this.client
          .vex(project_id, analysis_id)
          .catch((error: unknown) => {
            throw this.readError(
              `the VEX document of project ${project_id}`,
              error,
            );
          });
        const statements = document.statements.map((statement) =>
          this.summary(statement),
        );
        const kept = statements
          .filter(
            (statement) => status === undefined || statement.status === status,
          )
          .sort(
            (left, right) =>
              Number(right.impact_statement !== null) -
                Number(left.impact_statement !== null) ||
              left.vulnerability.localeCompare(right.vulnerability) ||
              left.package.localeCompare(right.package),
          );
        const { rows, truncated } = this.capped(kept, limit);
        return this.result({
          author: document.author,
          timestamp: document.timestamp,
          total: kept.length,
          counts: {
            affected: statements.filter(
              (statement) => statement.status === VexStatus.Affected,
            ).length,
            not_affected: statements.filter(
              (statement) => statement.status === VexStatus.NotAffected,
            ).length,
          },
          statements: rows,
          truncated,
        });
      },
    );
  }

  /**
   * Keeps what an assistant needs of a statement, without its timestamp and product
   *
   * @param statement The statement as the API sent it
   * @returns the statement's summary
   */
  private summary(statement: OpenVexStatement): StatementSummary {
    const packages = statement.products.flatMap((product) =>
      (product.subcomponents ?? []).map((subcomponent) => subcomponent["@id"]),
    );
    return {
      vulnerability: statement.vulnerability.name,
      aliases: statement.vulnerability.aliases ?? [],
      package: packages.join(", "),
      status: statement.status,
      justification: statement.justification ?? null,
      impact_statement: statement.impact_statement ?? null,
      action_statement: statement.action_statement ?? null,
    };
  }
}
