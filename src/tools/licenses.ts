import { type McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { type License } from "../codeclarity";
import { AnalysisResultsTool } from "./analysis-results-tool";

const licenseSchema = z.object({
  id: z.string().describe("the SPDX id, such as MIT"),
  name: z.string(),
  category: z.string().describe("such as permissive or copy_left"),
  compliance_violation: z
    .boolean()
    .describe("true when the organization's policy forbids it"),
  dependencies: z
    .array(z.string())
    .describe("the dependencies under it, as name@version"),
  workspaces: z.array(z.string()).describe("the workspaces it was found in"),
});
type LicenseSummary = z.infer<typeof licenseSchema>;

/** list_licenses: lists the licenses of an analysis, the policy violations first. */
export class ListLicensesTool extends AnalysisResultsTool {
  /**
   * Registers list_licenses on a server
   *
   * @param server The server to register the tool on
   */
  register(server: McpServer): void {
    server.registerTool(
      "list_licenses",
      {
        description:
          "List the licenses of a project's dependencies, each with the dependencies under it: the policy violations first, then the most used, up to limit. By default reads the project's most recent ended analysis, and every workspace of it unless workspace names one.",
        inputSchema: z.object({
          ...AnalysisResultsTool.targetInput,
          ...AnalysisResultsTool.limitInput,
        }),
        outputSchema: z.object({
          analysis_id: z
            .string()
            .describe("the analysis the licenses come from"),
          workspaces: z.array(z.string()).describe("the workspaces read"),
          total: z
            .number()
            .describe(
              "how many distinct licenses the workspaces have, before limit",
            ),
          licenses: z.array(licenseSchema),
          ...AnalysisResultsTool.truncatedOutput,
        }),
        annotations: this.annotations("List licenses"),
      },
      async ({ project_id, analysis_id, workspace, limit }) => {
        const analysis = await this.endedAnalysis(project_id, analysis_id);
        const workspaces = await this.workspaces(
          project_id,
          analysis.id,
          workspace,
        );
        const licenses = new Map<string, LicenseSummary>();
        const reads = await this.readEachWorkspace(
          workspaces,
          async (readWorkspace) => ({
            readWorkspace,
            workspaceLicenses: await this.client
              .licenses(project_id, analysis.id, readWorkspace)
              .catch((error: unknown) => {
                throw this.readError(
                  `the licenses of workspace ${readWorkspace} of analysis ${analysis.id}`,
                  error,
                );
              }),
          }),
        );
        for (const { readWorkspace, workspaceLicenses } of reads) {
          for (const license of workspaceLicenses) {
            const summary = this.summary(license, readWorkspace);
            const earlier = licenses.get(summary.id);
            if (earlier === undefined) {
              licenses.set(summary.id, summary);
            } else {
              earlier.compliance_violation ||= summary.compliance_violation;
              earlier.dependencies = [
                ...new Set([...earlier.dependencies, ...summary.dependencies]),
              ];
              earlier.workspaces.push(readWorkspace);
            }
          }
        }
        const ordered = [...licenses.values()].sort(
          (left, right) =>
            Number(right.compliance_violation) -
              Number(left.compliance_violation) ||
            right.dependencies.length - left.dependencies.length,
        );
        const { rows, truncated } = this.capped(ordered, limit);
        return this.result({
          analysis_id: analysis.id,
          workspaces,
          total: licenses.size,
          licenses: rows,
          truncated,
        });
      },
    );
  }

  /**
   * Keeps what an assistant needs of a license, without its text and properties
   *
   * @param license The license as the API sent it
   * @param workspace The workspace it was found in
   * @returns the license's summary
   */
  private summary(license: License, workspace: string): LicenseSummary {
    return {
      id: license.id,
      name: license.name,
      category: license.license_category,
      compliance_violation: license.license_compliance_violation,
      dependencies: license.deps_using_license,
      workspaces: [workspace],
    };
  }
}
