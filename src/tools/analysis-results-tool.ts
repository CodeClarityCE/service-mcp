import { z } from "zod";
import { type AnalysisSummary } from "../codeclarity";
import { mapConcurrently } from "./concurrently";
import { ReadOnlyTool } from "./tool";

// How many workspaces a tool reads at once: a monorepo answers faster without flooding the instance.
const concurrentWorkspaceReads = 4;

// The statuses of an analysis that has results, as the CLI reads them.
const endedStatuses = new Set(["completed", "finished", "success"]);

/** A tool that reads the results of one analysis of a project, in one workspace or all of them. */
export abstract class AnalysisResultsTool extends ReadOnlyTool {
  /** The inputs that name the results: a project, one of its analyses, and optionally one workspace. */
  protected static readonly targetInput = {
    project_id: z.string().describe("the project's id, from list_projects"),
    analysis_id: z
      .string()
      .optional()
      .describe(
        "one of the project's analyses, from list_analyses; by default its most recent ended one",
      ),
    workspace: z
      .string()
      .optional()
      .describe(
        'one workspace, such as "." for the project\'s root; by default every workspace of the analysis',
      ),
  };

  /**
   * Names the workspaces to read: the one asked for, or every workspace of the analysis
   * @throws {Error} If the workspaces cannot be read, or the analysis has none
   *
   * @param projectId The id of the project
   * @param analysisId The id of the analysis
   * @param workspace The workspace asked for, or undefined for all of them
   * @returns the workspaces
   */
  protected async workspaces(
    projectId: string,
    analysisId: string,
    workspace: string | undefined,
  ): Promise<string[]> {
    if (workspace !== undefined) {
      return [workspace];
    }
    const workspaces = await this.client
      .workspaces(projectId, analysisId)
      .catch((error: unknown) => {
        throw this.readError(`the workspaces of analysis ${analysisId}`, error);
      });
    if (workspaces.length === 0) {
      throw new Error(`analysis ${analysisId} has no workspace`);
    }
    return workspaces;
  }

  /**
   * Reads each workspace, a few at once, and keeps the results in the workspaces' order
   * @throws {Error} The first error a read throws
   *
   * @param workspaces The workspaces to read
   * @param read Reads one workspace
   * @returns the result of each workspace, in the order of workspaces
   */
  protected async readEachWorkspace<Result>(
    workspaces: string[],
    read: (workspace: string) => Promise<Result>,
  ): Promise<Result[]> {
    return mapConcurrently(workspaces, concurrentWorkspaceReads, read);
  }

  /**
   * Finds the analysis whose results the tool reads, and refuses one that has none yet
   * @throws {Error} If the project has no such analysis, or it has not ended
   *
   * @param projectId The id of the project
   * @param analysisId The analysis asked for, or undefined for the most recent ended one
   * @returns the analysis
   */
  protected async endedAnalysis(
    projectId: string,
    analysisId: string | undefined,
  ): Promise<AnalysisSummary> {
    const analyses = await this.client
      .analyses(projectId)
      .catch((error: unknown) => {
        throw this.readError(`the analyses of project ${projectId}`, error);
      });
    if (analysisId === undefined) {
      const latest = analyses
        .filter((analysis) => endedStatuses.has(analysis.status))
        .sort((left, right) =>
          right.created_on.localeCompare(left.created_on),
        )[0];
      if (latest === undefined) {
        throw new Error(`project ${projectId} has no ended analysis yet`);
      }
      return latest;
    }
    const analysis = analyses.find((candidate) => candidate.id === analysisId);
    if (analysis === undefined) {
      throw new Error(`project ${projectId} has no analysis ${analysisId}`);
    }
    if (!endedStatuses.has(analysis.status)) {
      throw new Error(
        `analysis ${analysisId} is ${analysis.status}, so it has no results yet`,
      );
    }
    return analysis;
  }
}
