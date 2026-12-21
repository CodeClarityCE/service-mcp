import { type McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import {
  type Finding,
  type HiddenCounts,
  type MaliciousPackage,
} from "../codeclarity";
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

/** Why the API leaves a finding out of its list by default (ADR 0013, ADR 0028). */
export const HiddenReason = {
  Contradicted: "contradicted",
  RetiredAll: "retired_all",
  Excepted: "excepted",
} as const;
export type HiddenReason = (typeof HiddenReason)[keyof typeof HiddenReason];

const hiddenSchema = z
  .object({
    contradicted: z.number(),
    retired_all: z.number(),
    excepted: z.number(),
  })
  .nullable()
  .describe(
    "how many vulnerability instances (one vulnerability in one dependency of one workspace) the default view leaves out, per reason, whether or not show_hidden lists them: contradicted by another source, retired by every source, or covered by an exception of the organization. null when the instance does not report it",
  );

const findingSchema = z.object({
  vulnerability: z.string().describe("such as CVE-2021-44906 or GHSA-…"),
  severity: z.string().describe("CRITICAL, HIGH, MEDIUM, LOW or NONE"),
  score: z.number().describe("the CVSS score, 0 to 10"),
  affected: z
    .array(z.string())
    .describe("the dependencies it affects, as name@version"),
  workspaces: z.array(z.string()).describe("the workspaces it was found in"),
  description: z.string(),
  hidden_because: z
    .array(z.enum(Object.values(HiddenReason)))
    .describe(
      "why the default view leaves some or all of its affected dependencies out; empty unless show_hidden",
    ),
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
          "List the vulnerabilities an analysis found in a project's dependencies, the most serious first up to limit, and the malicious packages it found apart from them. By default reads the project's most recent ended analysis. Leaves out, as the API does by default, the findings an exception covers, that another source contradicts or that every source retired, and says in hidden how many it left out: report them, as an empty list does not mean the project has no vulnerability at all. show_hidden lists them too. Reads every workspace of the analysis unless workspace names one, and lists a vulnerability once with every workspace it is in.",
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
          show_hidden: z
            .boolean()
            .default(false)
            .describe(
              "also list the contradicted, retired and excepted findings, each saying why in hidden_because",
            ),
          ...AnalysisResultsTool.limitInput,
        }),
        outputSchema: z.object({
          analysis_id: z
            .string()
            .describe("the analysis the findings come from"),
          workspaces: z.array(z.string()).describe("the workspaces read"),
          total: z
            .number()
            .describe(
              "how many distinct vulnerabilities the workspaces have before min_severity and limit; without the excepted, contradicted and retired ones unless show_hidden",
            ),
          hidden: hiddenSchema,
          findings: z.array(findingSchema),
          ...AnalysisResultsTool.truncatedOutput,
          malicious_packages: z
            .array(maliciousPackageSchema)
            .describe(
              "packages known to be malicious, whatever min_severity and limit are: remove them, do not upgrade them",
            ),
        }),
        annotations: this.annotations("Get findings"),
      },
      async ({
        project_id,
        analysis_id,
        workspace,
        min_severity,
        show_hidden,
        limit,
      }) => {
        const analysis = await this.endedAnalysis(project_id, analysis_id);
        const workspaces = await this.workspaces(
          project_id,
          analysis.id,
          workspace,
        );
        const findings = new Map<string, FindingSummary>();
        const maliciousPackages = new Map<string, MaliciousPackageSummary>();
        let hidden: HiddenCounts | null = {
          contradicted: 0,
          retired_all: 0,
          excepted: 0,
        };
        const reads = await this.readEachWorkspace(
          workspaces,
          async (readWorkspace) => {
            const where = `workspace ${readWorkspace} of analysis ${analysis.id}`;
            const workspaceFindings = await this.client
              .findings(project_id, analysis.id, readWorkspace, show_hidden)
              .catch((error: unknown) => {
                throw this.readError(`the findings of ${where}`, error);
              });
            const workspaceMaliciousPackages = await this.client
              .maliciousPackages(project_id, analysis.id, readWorkspace)
              .catch((error: unknown) => {
                throw this.readError(
                  `the malicious packages of ${where}`,
                  error,
                );
              });
            return {
              readWorkspace,
              workspaceFindings,
              workspaceMaliciousPackages,
            };
          },
        );
        for (const {
          readWorkspace,
          workspaceFindings,
          workspaceMaliciousPackages,
        } of reads) {
          hidden = this.addHidden(hidden, workspaceFindings.hidden);
          for (const finding of workspaceFindings.findings) {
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
        const { rows, truncated } = this.capped(kept, limit);
        return this.result({
          analysis_id: analysis.id,
          workspaces,
          total: findings.size,
          hidden,
          findings: rows,
          truncated,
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
  private merge<
    Summary extends {
      workspaces: string[];
      affected?: string[];
      hidden_because?: HiddenReason[];
    },
  >(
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
    if (
      earlier.hidden_because !== undefined &&
      summary.hidden_because !== undefined
    ) {
      earlier.hidden_because = [
        ...new Set([...earlier.hidden_because, ...summary.hidden_because]),
      ];
    }
  }

  /**
   * Adds a workspace's counts of hidden findings to the ones of the workspaces read before
   *
   * @param sum The counts so far, or null once a workspace did not report them
   * @param counts The workspace's counts, or null when the instance does not report them
   * @returns the sum, or null when any workspace did not report its counts
   */
  private addHidden(
    sum: HiddenCounts | null,
    counts: HiddenCounts | null,
  ): HiddenCounts | null {
    if (sum === null || counts === null) {
      return null;
    }
    return {
      contradicted: sum.contradicted + counts.contradicted,
      retired_all: sum.retired_all + counts.retired_all,
      excepted: sum.excepted + counts.excepted,
    };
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
      hidden_because: this.hiddenBecause(finding),
    };
  }

  /**
   * Says why the API would leave a finding's affected dependencies out by default
   *
   * @param finding The finding as the API sent it
   * @returns the reasons, each once, empty when none of its dependencies is hidden
   */
  private hiddenBecause(finding: Finding): HiddenReason[] {
    const reasons = new Set<HiddenReason>();
    for (const affected of finding.Affected) {
      if (affected.Hidden === HiddenReason.Contradicted) {
        reasons.add(HiddenReason.Contradicted);
      } else if (affected.Hidden === HiddenReason.RetiredAll) {
        reasons.add(HiddenReason.RetiredAll);
      }
      if (affected.exception !== undefined) {
        reasons.add(HiddenReason.Excepted);
      }
    }
    return [...reasons];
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
