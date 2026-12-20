import { type McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { type Finding, type MaliciousPackage } from "../codeclarity";
import { AnalysisResultsTool } from "./analysis-results-tool";

/** How serious a finding is, as the API classes it. */
export const SeverityClass = {
  Critical: "CRITICAL",
  High: "HIGH",
  Medium: "MEDIUM",
  Low: "LOW",
  None: "NONE",
} as const;
export type SeverityClass = (typeof SeverityClass)[keyof typeof SeverityClass];

// From the most serious down, so a minimum keeps a prefix.
const severityOrder: string[] = Object.values(SeverityClass);

const findingSchema = z.object({
  vulnerability: z.string().describe("such as CVE-2021-44906 or GHSA-…"),
  severity: z.string().describe("CRITICAL, HIGH, MEDIUM, LOW or NONE"),
  score: z.number().describe("the CVSS score, 0 to 10"),
  affected: z
    .array(z.string())
    .describe("the dependencies it affects, as name@version"),
  workspaces: z.array(z.string()).describe("the workspaces it was found in"),
  description: z.string(),
});
type FindingSummary = z.infer<typeof findingSchema>;

const maliciousPackageSchema = z.object({
  advisory: z.string().describe("such as MAL-2025-1234"),
  dependency: z.string().describe("the malicious package, as name@version"),
  direct: z.boolean().describe("true when the project depends on it itself"),
  summary: z.string().nullable(),
  workspaces: z.array(z.string()).describe("the workspaces it was found in"),
});
type MaliciousPackageSummary = z.infer<typeof maliciousPackageSchema>;

/** get_findings: lists the vulnerabilities of an analysis, the most serious first. */
export class GetFindingsTool extends AnalysisResultsTool {
  /**
   * Registers get_findings on a server
   *
   * @param server The server to register the tool on
   */
  register(server: McpServer): void {
    server.registerTool(
      "get_findings",
      {
        description:
          "List the vulnerabilities an analysis found in a project's dependencies, the most serious first, and the malicious packages it found apart from them. By default reads the project's most recent ended analysis. Leaves out, as the API does by default, the findings an exception covers, that another source contradicts or that their source retired, so an empty list does not mean the project has no vulnerability at all. Reads every workspace of the analysis unless workspace names one, and lists a vulnerability once with every workspace it is in.",
        inputSchema: z.object({
          ...AnalysisResultsTool.targetInput,
          min_severity: z
            .enum([
              SeverityClass.Critical,
              SeverityClass.High,
              SeverityClass.Medium,
              SeverityClass.Low,
            ])
            .optional()
            .describe("only the findings of this class or above"),
        }),
        outputSchema: z.object({
          analysis_id: z
            .string()
            .describe("the analysis the findings come from"),
          workspaces: z.array(z.string()).describe("the workspaces read"),
          total: z
            .number()
            .describe(
              "how many distinct vulnerabilities the workspaces have before min_severity, without the excepted, contradicted and retired ones",
            ),
          findings: z.array(findingSchema),
          malicious_packages: z
            .array(maliciousPackageSchema)
            .describe(
              "packages known to be malicious, whatever min_severity is: remove them, do not upgrade them",
            ),
        }),
        annotations: this.annotations("Get findings"),
      },
      async ({ project_id, analysis_id, workspace, min_severity }) => {
        const analysis = await this.endedAnalysis(project_id, analysis_id);
        const workspaces = await this.workspaces(
          project_id,
          analysis.id,
          workspace,
        );
        const findings = new Map<string, FindingSummary>();
        const maliciousPackages = new Map<string, MaliciousPackageSummary>();
        for (const readWorkspace of workspaces) {
          const where = `workspace ${readWorkspace} of analysis ${analysis.id}`;
          const workspaceFindings = await this.client
            .findings(project_id, analysis.id, readWorkspace)
            .catch((error: unknown) => {
              throw this.readError(`the findings of ${where}`, error);
            });
          const workspaceMaliciousPackages = await this.client
            .maliciousPackages(project_id, analysis.id, readWorkspace)
            .catch((error: unknown) => {
              throw this.readError(`the malicious packages of ${where}`, error);
            });
          for (const finding of workspaceFindings) {
            this.merge(findings, this.summary(finding, readWorkspace), [
              finding.Vulnerability,
            ]);
          }
          for (const maliciousPackage of workspaceMaliciousPackages) {
            const summary = this.maliciousPackageSummary(
              maliciousPackage,
              readWorkspace,
            );
            this.merge(maliciousPackages, summary, [
              summary.advisory,
              summary.dependency,
            ]);
          }
        }
        const kept = [...findings.values()]
          .filter(
            (finding) =>
              min_severity === undefined || this.atLeast(finding, min_severity),
          )
          .sort((left, right) => right.score - left.score);
        return this.result({
          analysis_id: analysis.id,
          workspaces,
          total: findings.size,
          findings: kept,
          malicious_packages: [...maliciousPackages.values()],
        });
      },
    );
  }

  /**
   * Adds a workspace's summary to the ones already read, joining it with an earlier one of the same key
   *
   * @param summaries The summaries read so far, by key
   * @param summary The summary of one workspace
   * @param keyParts What makes two summaries the same, such as the vulnerability's id
   */
  private merge<Summary extends { workspaces: string[]; affected?: string[] }>(
    summaries: Map<string, Summary>,
    summary: Summary,
    keyParts: string[],
  ): void {
    const key = JSON.stringify(keyParts);
    const earlier = summaries.get(key);
    if (earlier === undefined) {
      summaries.set(key, summary);
      return;
    }
    earlier.workspaces.push(...summary.workspaces);
    if (earlier.affected !== undefined && summary.affected !== undefined) {
      earlier.affected = [
        ...new Set([...earlier.affected, ...summary.affected]),
      ];
    }
  }

  /**
   * Keeps what an assistant needs of a finding, without its CVSS details and import paths
   *
   * @param finding The finding as the API sent it
   * @param workspace The workspace it was found in
   * @returns the finding's summary
   */
  private summary(finding: Finding, workspace: string): FindingSummary {
    return {
      vulnerability: finding.Vulnerability,
      severity: finding.Severity.SeverityClass,
      score: finding.Severity.Severity,
      affected: finding.Affected.map(
        (affected) =>
          `${affected.AffectedDependency}@${affected.AffectedVersion}`,
      ),
      workspaces: [workspace],
      description: finding.Description,
    };
  }

  /**
   * Keeps what an assistant needs of a malicious package, without its details and references
   *
   * @param maliciousPackage The malicious package as the API sent it
   * @param workspace The workspace it was found in
   * @returns the malicious package's summary
   */
  private maliciousPackageSummary(
    maliciousPackage: MaliciousPackage,
    workspace: string,
  ): MaliciousPackageSummary {
    return {
      advisory: maliciousPackage.AdvisoryId,
      dependency: `${maliciousPackage.AffectedDependency}@${maliciousPackage.AffectedVersion}`,
      direct: maliciousPackage.DirectDependency,
      summary: maliciousPackage.Summary ?? null,
      workspaces: [workspace],
    };
  }

  /**
   * Tells whether a finding is at least as serious as a minimum
   *
   * @param finding The finding's summary
   * @param minimum The least serious class to keep
   * @returns true when the finding's class is the minimum or above
   */
  private atLeast(finding: FindingSummary, minimum: SeverityClass): boolean {
    const rank = severityOrder.indexOf(finding.severity);
    return rank !== -1 && rank <= severityOrder.indexOf(minimum);
  }
}
