/** An error answer of the API, with the message it sent. */
export class ApiError extends Error {
  /**
   * Builds the message from what the API sent, keeping only the parts it gave
   *
   * @param status The HTTP status
   * @param code The API's error_code, or "" when it sent none
   * @param apiMessage The API's error_message, or "" when it sent none
   */
  constructor(
    readonly status: number,
    readonly code: string,
    readonly apiMessage: string,
  ) {
    super(
      code !== "" && apiMessage !== ""
        ? `${apiMessage} (HTTP ${String(status)}, ${code})`
        : apiMessage !== ""
          ? `${apiMessage} (HTTP ${String(status)})`
          : `HTTP ${String(status)}`,
    );
    this.name = "ApiError";
  }
}

/** One page of a paginated answer. */
export interface Page<T> {
  data: T[];
  page: number;
  total_pages: number;
  total_entries: number;
}

/** An analysis of a project, without its plugins' results. */
export interface AnalysisSummary {
  id: string;
  status: string;
  branch: string;
  tag: string | null;
  created_on: string;
  failure_reason: string | null;
}

/** A project of the organization, with its analyses. */
export interface Project {
  id: string;
  name: string;
  // FILE for an upload, or the host of a linked repository, such as GITHUB.
  type: string;
  url: string;
  default_branch: string;
  added_on: string;
  analyses: AnalysisSummary[];
}

/** One vulnerability an analysis found, with every dependency it affects. */
export interface Finding {
  Vulnerability: string;
  Severity: { Severity: number; SeverityClass: string };
  Affected: {
    AffectedDependency: string;
    AffectedVersion: string;
    // Why the list hides this entry by default, contradicted or retired_all; absent when it does not.
    Hidden?: string;
    // The exception that covers this entry, which also hides it by default; absent when none does.
    exception?: VulnerabilityException;
  }[];
  Description: string;
}

/** How many vulnerability instances the list leaves out by default, per reason. */
export interface HiddenCounts {
  // Every source match is contradicted by a source of another origin.
  contradicted: number;
  // Every source that recorded the instance retired it.
  retired_all: number;
  // An exception of the organization covers the instance.
  excepted: number;
}

/** The vulnerabilities of one workspace, and how many the default list leaves out. */
export interface WorkspaceFindings {
  findings: Finding[];
  // null when the instance does not report what it leaves out.
  hidden: HiddenCounts | null;
}

/** A page of the list of vulnerabilities, which also says what it leaves out. */
interface FindingsPage extends Page<Finding> {
  hidden_counts?: { contradicted?: number; retired_all?: number };
  excepted_instance_count?: number;
}

/** A package version flagged as malicious, which the API lists apart from vulnerabilities. */
export interface MaliciousPackage {
  AdvisoryId: string;
  AffectedDependency: string;
  AffectedVersion: string;
  DirectDependency: boolean;
  Summary?: string;
}

/** A license an analysis found, with the dependencies under it. */
export interface License {
  id: string;
  name: string;
  license_category: string;
  license_compliance_violation: boolean;
  unable_to_infer: boolean;
  deps_using_license: string[];
}

/** One dependency of an analysis's workspace, as the SBOM records it. */
export interface Dependency {
  name: string;
  version: string;
  latest_version: string;
  license: string;
  direct: boolean;
  transitive: boolean;
  release_date: string;
  lastest_release_date: string;
  vulnerabilities: string[];
  severity_dist: Record<string, number>;
}

/** One row of a workspace's SBOM: a dependency, as the SBOM list sends it. */
export interface SbomEntry {
  name: string;
  version: string;
  // The newest version published, or "" when the analysis did not find it.
  newest_release: string;
  dev: boolean;
  prod: boolean;
  // How many times the workspace depends on it itself; 0 for a transitive dependency.
  is_direct_count: number;
  ecosystem?: string;
  deprecated?: boolean;
  deprecated_message?: string;
  license?: string;
}

/** Which dependencies of a SBOM to list, as the API filters them. */
export const SbomFilter = {
  Direct: "user_installed",
  Transitive: "not_user_installed",
  Outdated: "outdated",
  Deprecated: "deprecated",
  Unlicensed: "unlicensed",
} as const;
export type SbomFilter = (typeof SbomFilter)[keyof typeof SbomFilter];

/** A node of the dependency graph: a dependency, and the ones that import it. */
export interface GraphNode {
  // name@version, or __VIRTUAL_ROOT__ for the workspace itself.
  id: string;
  parentIds: string[];
  prod: boolean;
  dev: boolean;
}

/** One upgrade that fixes vulnerabilities, and where to make it. */
export interface Fix {
  rank: {
    severity_class: string;
    known_exploited: boolean;
    high_epss: boolean;
  };
  // upgrade_direct, or force_version for a transitive dependency.
  kind: string;
  package: string;
  target_version: string;
  potentially_breaking: boolean;
  vulnerability_id: string;
  vulnerability_count: number;
  project_count: number;
  remediations: {
    project_id: string;
    project_name: string;
    workspace: string;
    command: string;
  }[];
}

/** Why an organization does not treat a vulnerability instance as one to fix. */
export interface VulnerabilityException {
  // not_affected, false_positive or accepted_risk.
  kind: string;
  // One of the five VEX justifications for not_affected; null for the other kinds.
  justification: string | null;
  statement: string;
  // null when it never expires.
  expires_on: string | null;
}

/** A vulnerability as the organization knows it, and the projects it affects. */
export interface Vulnerability {
  vulnerability_id: string;
  severity_class: string;
  severity_score: number;
  details: {
    description: string;
    published: string | null;
    weaknesses: { id: string; name: string }[];
    epss: { score: number; percentile: number } | null;
    aliases: string[];
    references: { url: string }[];
    affected: { package: string; fixed_versions: string[] }[];
    // null, or CISA's Known Exploited Vulnerabilities entry when it lists it.
    known_exploited: {
      date_added: string;
      known_ransomware_use: boolean;
    } | null;
  };
  projects: {
    project_id: string;
    project_name: string;
    analysis_id: string;
    // The branch or tag the analysis read.
    ref: string;
    instances: {
      package: string;
      installed_version: string;
      workspace: string;
      prod: boolean;
      fixed_version: string | null;
      // null when no exception applies.
      exception: VulnerabilityException | null;
    }[];
  }[];
}

/** One statement of an OpenVEX document: what the organization says of one vulnerable package version. */
export interface OpenVexStatement {
  vulnerability: { name: string; aliases?: string[] };
  products: { "@id": string; subcomponents?: { "@id": string }[] }[];
  // affected, or not_affected when an exception says so.
  status: string;
  justification?: string;
  // The exception's statement, when one covers the instance.
  impact_statement?: string;
  // What to do: the upgrade that fixes it, or until when a risk is accepted.
  action_statement?: string;
}

/** A project's OpenVEX 0.2.0 document, as the API exports it. */
export interface OpenVexDocument {
  author: string;
  timestamp: string;
  statements: OpenVexStatement[];
}

/** Reads one organization of one instance with an Organization token. */
export class CodeClarityClient {
  private readonly baseUrl: string;

  /**
   * @param baseUrl The API's base URL, such as https://codeclarity.example.com/api
   * @param organizationId The id of the organization every call reads
   * @param token The Organization token, sent as a Bearer token
   */
  constructor(
    baseUrl: string,
    readonly organizationId: string,
    private readonly token: string,
  ) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
  }

  /**
   * Counts the organization's projects, which any read token may see
   * @throws {ApiError} If the API refuses the token or the call
   *
   * @returns the number of projects of the organization
   */
  async projectCount(): Promise<number> {
    const page = await this.get<Page<unknown>>(["projects"], {
      page: "0",
      entries_per_page: "1",
    });
    return page.total_entries;
  }

  /**
   * Lists the organization's projects
   * @throws {ApiError} If the API refuses the token or the call
   *
   * @param search Only the projects whose name contains this text, or every project
   * @returns the projects, each with its analyses
   */
  async projects(search?: string): Promise<Project[]> {
    return this.all<Project>(
      ["projects"],
      search === undefined ? {} : { search_key: search },
    );
  }

  /**
   * Lists the analyses of a project
   * @throws {ApiError} If the API refuses the token, or the project is not the organization's
   *
   * @param projectId The id of the project
   * @returns the project's analyses, in the API's order
   */
  async analyses(projectId: string): Promise<AnalysisSummary[]> {
    return this.all<AnalysisSummary>(["projects", projectId, "analyses"]);
  }

  /**
   * Lists the workspaces of an analysis, such as "." for the project's root and one per nested project
   * @throws {ApiError} If the API refuses the token, or the analysis is not the organization's
   *
   * @param projectId The id of the project
   * @param analysisId The id of one of its analyses
   * @returns the workspaces, in the API's order
   */
  async workspaces(projectId: string, analysisId: string): Promise<string[]> {
    const answer = await this.get<{ data: { workspaces: string[] } }>([
      "projects",
      projectId,
      "analysis",
      analysisId,
      "sbom",
      "workspaces",
    ]);
    return answer.data.workspaces;
  }

  /**
   * Lists the vulnerabilities an analysis found in a workspace, and counts the ones the list leaves out by default
   * @throws {ApiError} If the API refuses the token, or the analysis is not the organization's
   *
   * @param projectId The id of the project
   * @param analysisId The id of one of its analyses
   * @param workspace The workspace, such as "." for the project's root
   * @param showHidden Whether to list the contradicted, retired and excepted findings too
   * @returns the findings in the API's order, and the counts of the hidden ones
   */
  async findings(
    projectId: string,
    analysisId: string,
    workspace: string,
    showHidden = false,
  ): Promise<WorkspaceFindings> {
    const query: Record<string, string> = showHidden
      ? {
          workspace,
          show_contradicted: "true",
          show_retired: "true",
          show_excepted: "true",
        }
      : { workspace };
    const { items, first } = await this.pages<FindingsPage>(
      ["projects", projectId, "analysis", analysisId, "vulnerabilities"],
      query,
    );
    const counts = first.hidden_counts;
    const excepted = first.excepted_instance_count;
    return {
      findings: items,
      hidden:
        counts === undefined || excepted === undefined
          ? null
          : {
              contradicted: counts.contradicted ?? 0,
              retired_all: counts.retired_all ?? 0,
              excepted,
            },
    };
  }

  /**
   * Lists the malicious packages an analysis found in a workspace
   * @throws {ApiError} If the API refuses the token, or the analysis is not the organization's
   *
   * @param projectId The id of the project
   * @param analysisId The id of one of its analyses
   * @param workspace The workspace, such as "." for the project's root
   * @returns the malicious packages, empty for an analysis made before the API listed them apart
   */
  async maliciousPackages(
    projectId: string,
    analysisId: string,
    workspace: string,
  ): Promise<MaliciousPackage[]> {
    const answer = await this.get<{ data: MaliciousPackage[] }>(
      [
        "projects",
        projectId,
        "analysis",
        analysisId,
        "vulnerabilities",
        "malicious-packages",
      ],
      { workspace },
    );
    return answer.data;
  }

  /**
   * Lists the licenses an analysis found in a workspace
   * @throws {ApiError} If the API refuses the token, or the analysis is not the organization's
   *
   * @param projectId The id of the project
   * @param analysisId The id of one of its analyses
   * @param workspace The workspace, such as "." for the project's root
   * @returns the licenses, each with the dependencies under it
   */
  async licenses(
    projectId: string,
    analysisId: string,
    workspace: string,
  ): Promise<License[]> {
    return this.all<License>(
      ["projects", projectId, "analysis", analysisId, "licenses"],
      { workspace },
    );
  }

  /**
   * Lists the dependencies of an analysis's workspace, as its SBOM records them
   * @throws {ApiError} If the API refuses the token, or the analysis is not the organization's
   *
   * @param projectId The id of the project
   * @param analysisId The id of one of its analyses
   * @param workspace The workspace, such as "." for the project's root
   * @param search Only the dependencies whose name or version contains this text, or every one
   * @param filters Only the dependencies that match every filter
   * @returns the dependencies, in the API's order
   */
  async sbom(
    projectId: string,
    analysisId: string,
    workspace: string,
    search?: string,
    filters: SbomFilter[] = [],
  ): Promise<SbomEntry[]> {
    const query: Record<string, string> = { workspace };
    if (search !== undefined) {
      query["search_key"] = search;
    }
    if (filters.length > 0) {
      query["active_filters"] = filters.join(",");
    }
    return this.all<SbomEntry>(
      ["projects", projectId, "analysis", analysisId, "sbom"],
      query,
    );
  }

  /**
   * Reads one dependency of an analysis's workspace
   * @throws {ApiError} If the API refuses the token, or the workspace has no such dependency
   *
   * @param projectId The id of the project
   * @param analysisId The id of one of its analyses
   * @param workspace The workspace, such as "." for the project's root
   * @param dependency The dependency, as name@version
   * @returns the dependency
   */
  async dependency(
    projectId: string,
    analysisId: string,
    workspace: string,
    dependency: string,
  ): Promise<Dependency> {
    const answer = await this.get<{ data: Dependency }>(
      ["projects", projectId, "analysis", analysisId, "sbom", "dependency"],
      { workspace, dependency },
    );
    return answer.data;
  }

  /**
   * Reads the part of the dependency graph that leads from the workspace to one dependency
   * @throws {ApiError} If the API refuses the token, or the workspace has no such dependency
   *
   * @param projectId The id of the project
   * @param analysisId The id of one of its analyses
   * @param workspace The workspace, such as "." for the project's root
   * @param dependency The dependency, as name@version
   * @returns the dependency's node and the nodes of every dependency that leads to it
   */
  async dependencyGraph(
    projectId: string,
    analysisId: string,
    workspace: string,
    dependency: string,
  ): Promise<GraphNode[]> {
    const answer = await this.get<{ data: GraphNode[] }>(
      [
        "projects",
        projectId,
        "analysis",
        analysisId,
        "sbom",
        "dependency",
        "graph",
      ],
      { workspace, dependency },
    );
    return answer.data;
  }

  /**
   * Ranks the organization's upgrades by how much each one fixes
   * @throws {ApiError} If the API refuses the token or the limit
   *
   * @param limit How many upgrades to return, 1 to 50
   * @returns the upgrades, the one that fixes the most first
   */
  async fixNext(limit: number): Promise<Fix[]> {
    const answer = await this.get<{ data: Fix[] }>(
      ["remediations", "fix-next"],
      { limit: String(limit) },
    );
    return answer.data;
  }

  /**
   * Reads what the organization knows of one vulnerability
   * @throws {ApiError} If the API refuses the token, or knows no such vulnerability
   *
   * @param vulnerabilityId The vulnerability's id, such as CVE-2021-44906 or a GHSA id
   * @returns the vulnerability and the organization's projects it affects, excepted instances included
   */
  async vulnerability(vulnerabilityId: string): Promise<Vulnerability> {
    const answer = await this.get<{ data: Vulnerability }>(
      ["vulnerabilities", vulnerabilityId],
      { show_excepted: "true" },
    );
    return answer.data;
  }

  /**
   * Exports a project's VEX document, which states every vulnerability instance and the exception covering it
   * @throws {ApiError} If the API refuses the token, or the project has no analysis with vulnerability results
   *
   * @param projectId The id of the project
   * @param analysisId One of its analyses, or undefined for the one the API reads by default
   * @returns the OpenVEX document
   */
  async vex(projectId: string, analysisId?: string): Promise<OpenVexDocument> {
    return this.get<OpenVexDocument>(
      ["projects", projectId, "vex"],
      analysisId === undefined
        ? { format: "openvex" }
        : { format: "openvex", analysis_id: analysisId },
    );
  }

  /**
   * Reads every page of a paginated route of the organization
   * @throws {ApiError} If the API answers with an error status
   *
   * @param parts The path segments after /org/{organizationId}
   * @param query The query parameters, without page and entries_per_page
   * @returns the items of every page, in the API's order
   */
  private async all<T>(
    parts: string[],
    query: Record<string, string> = {},
  ): Promise<T[]> {
    const { items } = await this.pages<Page<T>>(parts, query);
    return items;
  }

  /**
   * Reads every page of a paginated route of the organization, keeping the first page for what it says beside its items
   * @throws {ApiError} If the API answers with an error status
   *
   * @param parts The path segments after /org/{organizationId}
   * @param query The query parameters, without page and entries_per_page
   * @returns the items of every page in the API's order, and the first page
   */
  private async pages<P extends Page<unknown>>(
    parts: string[],
    query: Record<string, string> = {},
  ): Promise<{ items: P["data"]; first: P }> {
    const pageQuery = (page: number): Record<string, string> => ({
      ...query,
      page: String(page),
      entries_per_page: "100",
    });
    const first = await this.get<P>(parts, pageQuery(0));
    const items = [...first.data];
    for (let page = 1; page < first.total_pages; page++) {
      const answer = await this.get<P>(parts, pageQuery(page));
      items.push(...answer.data);
    }
    return { items, first };
  }

  /**
   * Reads a route of the organization, such as get(["projects", id])
   * @throws {ApiError} If the API answers with an error status
   * @throws {Error} If the answer is not JSON
   *
   * @param parts The path segments after /org/{organizationId}, each one encoded
   * @param query The query parameters
   * @returns the API's answer, parsed as JSON
   */
  private async get<T>(
    parts: string[],
    query: Record<string, string> = {},
  ): Promise<T> {
    const path = this.orgPath(parts);
    const url = new URL(this.baseUrl + path);
    for (const [key, value] of Object.entries(query)) {
      url.searchParams.set(key, value);
    }
    const response = await fetch(url, {
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${this.token}`,
      },
      signal: AbortSignal.timeout(60_000),
    });
    const body = await response.text();
    if (!response.ok) {
      throw errorOf(response.status, body);
    }
    try {
      return JSON.parse(body) as T;
    } catch (error) {
      throw new Error(`GET ${path}: unexpected answer`, { cause: error });
    }
  }

  /**
   * Builds the path of an organization route
   *
   * @param parts The path segments after /org/{organizationId}
   * @returns the path, with the organization id and every segment encoded
   */
  private orgPath(parts: string[]): string {
    return ["/org", this.organizationId, ...parts]
      .map((part, index) => (index === 0 ? part : encodeURIComponent(part)))
      .join("/");
  }
}

/**
 * Turns an error answer into an ApiError, keeping what the API explained
 *
 * @param status The HTTP status
 * @param body The answer's body, JSON or not
 * @returns the error, with error_code and error_message when the body has them
 */
function errorOf(status: number, body: string): ApiError {
  try {
    const answer = JSON.parse(body) as {
      error_code?: unknown;
      error_message?: unknown;
    };
    return new ApiError(
      status,
      typeof answer.error_code === "string" ? answer.error_code : "",
      typeof answer.error_message === "string" ? answer.error_message : "",
    );
  } catch {
    return new ApiError(status, "", "");
  }
}
