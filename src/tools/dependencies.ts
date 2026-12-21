import { type McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { type SbomEntry, SbomFilter } from "../codeclarity";
import { AnalysisResultsTool } from "./analysis-results-tool";

/** Which dependencies list_dependencies keeps, in the words an assistant uses. */
export const DependencyFilter = {
  Direct: "direct",
  Transitive: "transitive",
  Outdated: "outdated",
  Deprecated: "deprecated",
  Unlicensed: "unlicensed",
} as const;
export type DependencyFilter =
  (typeof DependencyFilter)[keyof typeof DependencyFilter];

// The API's name for each filter.
const apiFilters: Record<DependencyFilter, SbomFilter> = {
  [DependencyFilter.Direct]: SbomFilter.Direct,
  [DependencyFilter.Transitive]: SbomFilter.Transitive,
  [DependencyFilter.Outdated]: SbomFilter.Outdated,
  [DependencyFilter.Deprecated]: SbomFilter.Deprecated,
  [DependencyFilter.Unlicensed]: SbomFilter.Unlicensed,
};

const dependencySchema = z.object({
  name: z.string(),
  version: z.string(),
  latest_version: z
    .string()
    .nullable()
    .describe("the newest version published, or null when unknown"),
  direct: z
    .boolean()
    .describe(
      "true when a workspace depends on it itself, not through another dependency",
    ),
  dev_only: z
    .boolean()
    .describe("true when only development dependencies lead to it"),
  deprecated: z
    .string()
    .nullable()
    .describe(
      "its maintainers' deprecation message, or null when it is not deprecated",
    ),
  license: z
    .string()
    .nullable()
    .describe("its license, or null when none is recorded"),
  ecosystem: z.string().nullable().describe("such as npm or packagist"),
  workspaces: z.array(z.string()).describe("the workspaces it was found in"),
});
type DependencySummary = z.infer<typeof dependencySchema>;

/** list_dependencies: lists the dependencies of an analysis, as its SBOM records them. */
export class ListDependenciesTool extends AnalysisResultsTool {
  /**
   * Registers list_dependencies on a server
   *
   * @param server The server to register the tool on
   */
  register(server: McpServer): void {
    server.registerTool(
      "list_dependencies",
      {
        description:
          "List a project's dependencies, as the SBOM of an analysis records them: the direct ones first, then by name, up to limit. By default reads the project's most recent ended analysis, and every workspace of it unless workspace names one. Use filters to keep only the direct, transitive, outdated, deprecated or unlicensed ones, and explain_dependency to see one in detail.",
        inputSchema: z.object({
          ...AnalysisResultsTool.targetInput,
          search: z
            .string()
            .optional()
            .describe(
              "only the dependencies whose name or version contains this text",
            ),
          filters: z
            .array(z.enum(Object.values(DependencyFilter)))
            .default([])
            .describe("only the dependencies that match every one of these"),
          ...AnalysisResultsTool.limitInput,
        }),
        outputSchema: z.object({
          analysis_id: z
            .string()
            .describe("the analysis the dependencies come from"),
          workspaces: z.array(z.string()).describe("the workspaces read"),
          total: z
            .number()
            .describe("how many distinct dependencies match, before limit"),
          dependencies: z.array(dependencySchema),
          ...AnalysisResultsTool.truncatedOutput,
        }),
        annotations: this.annotations("List dependencies"),
      },
      async ({
        project_id,
        analysis_id,
        workspace,
        search,
        filters,
        limit,
      }) => {
        const analysis = await this.endedAnalysis(project_id, analysis_id);
        const workspaces = await this.workspaces(
          project_id,
          analysis.id,
          workspace,
        );
        const reads = await this.readEachWorkspace(
          workspaces,
          async (readWorkspace) => ({
            readWorkspace,
            entries: await this.client
              .sbom(
                project_id,
                analysis.id,
                readWorkspace,
                search,
                filters.map((filter) => apiFilters[filter]),
              )
              .catch((error: unknown) => {
                throw this.readError(
                  `the dependencies of workspace ${readWorkspace} of analysis ${analysis.id}`,
                  error,
                );
              }),
          }),
        );
        const dependencies = new Map<string, DependencySummary>();
        for (const { readWorkspace, entries } of reads) {
          for (const entry of entries) {
            const summary = this.summary(entry, readWorkspace);
            const key = `${summary.name}@${summary.version}`;
            const earlier = dependencies.get(key);
            if (earlier === undefined) {
              dependencies.set(key, summary);
            } else {
              earlier.direct ||= summary.direct;
              earlier.dev_only &&= summary.dev_only;
              earlier.workspaces.push(readWorkspace);
            }
          }
        }
        const ordered = [...dependencies.values()].sort(
          (left, right) =>
            Number(right.direct) - Number(left.direct) ||
            left.name.localeCompare(right.name) ||
            left.version.localeCompare(right.version),
        );
        const { rows, truncated } = this.capped(ordered, limit);
        return this.result({
          analysis_id: analysis.id,
          workspaces,
          total: dependencies.size,
          dependencies: rows,
          truncated,
        });
      },
    );
  }

  /**
   * Keeps what an assistant needs of a SBOM entry
   *
   * @param entry The entry as the API sent it
   * @param workspace The workspace it was found in
   * @returns the dependency's summary
   */
  private summary(entry: SbomEntry, workspace: string): DependencySummary {
    return {
      name: entry.name,
      version: entry.version,
      latest_version: entry.newest_release === "" ? null : entry.newest_release,
      direct: entry.is_direct_count > 0,
      dev_only: entry.dev && !entry.prod,
      deprecated:
        entry.deprecated === true ? (entry.deprecated_message ?? "") : null,
      license:
        entry.license === undefined || entry.license === ""
          ? null
          : entry.license,
      ecosystem: entry.ecosystem ?? null,
      workspaces: [workspace],
    };
  }
}
