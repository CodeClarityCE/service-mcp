import { Client } from "@modelcontextprotocol/client";
import { InMemoryTransport } from "@modelcontextprotocol/server";
import { beforeAll, describe, expect, it } from "vitest";
import { CodeClarityClient } from "./codeclarity";
import { configFromEnv } from "./config";
import { createServer } from "./tools/server";

// Run against a real instance only when its variables are set; see the README.
const configured =
  process.env["CODECLARITY_URL"] !== undefined &&
  process.env["CODECLARITY_ORG"] !== undefined &&
  process.env["CODECLARITY_TOKEN"] !== undefined;

/** A project with an ended analysis that has findings, and one of those findings. */
interface Target {
  projectId: string;
  vulnerabilityId: string;
  dependency: string;
}

/**
 * Connects a client to the server, on the instance the environment names
 *
 * @param token The Organization token to read with, the environment's by default
 * @returns the connected client
 */
async function connect(token?: string): Promise<Client> {
  const config = configFromEnv();
  const server = createServer(
    new CodeClarityClient(
      config.url,
      config.organizationId,
      token ?? config.token,
    ),
    "integration",
  );
  const [serverSide, clientSide] = InMemoryTransport.createLinkedPair();
  await server.connect(serverSide);
  const client = new Client({ name: "integration", version: "integration" });
  await client.connect(clientSide);
  return client;
}

/**
 * Calls a tool and fails the test when the tool answers with an error
 *
 * @param client The connected client
 * @param name The tool's name
 * @param args The tool's arguments
 * @returns the tool's structured content
 */
async function call(
  client: Client,
  name: string,
  args: Record<string, unknown> = {},
): Promise<Record<string, unknown>> {
  const result = await client.callTool({ name, arguments: args });
  expect(result.isError, JSON.stringify(result.content)).not.toBe(true);
  return result.structuredContent as Record<string, unknown>;
}

describe.skipIf(!configured)("every tool, on a real instance", () => {
  let client: Client;
  let target: Target;

  beforeAll(async () => {
    client = await connect();
    const { projects } = (await call(client, "list_projects")) as {
      projects: { id: string }[];
    };
    for (const project of projects) {
      const result = await client.callTool({
        name: "get_findings",
        arguments: { project_id: project.id },
      });
      const findings = (
        result.structuredContent as
          | { findings: { vulnerability: string; affected: string[] }[] }
          | undefined
      )?.findings;
      const finding = findings?.[0];
      const dependency = finding?.affected[0];
      if (finding !== undefined && dependency !== undefined) {
        target = {
          projectId: project.id,
          vulnerabilityId: finding.vulnerability,
          dependency,
        };
        return;
      }
    }
    throw new Error(
      "the organization needs a project whose last ended analysis has findings",
    );
  });

  it("whoami names the organization", async () => {
    const identity = await call(client, "whoami");

    expect(identity["organization_id"]).toBe(configFromEnv().organizationId);
    expect(identity["projects"]).toBeGreaterThan(0);
  });

  it("list_analyses lists the project's analyses", async () => {
    const { analyses } = (await call(client, "list_analyses", {
      project_id: target.projectId,
    })) as { analyses: unknown[] };

    expect(analyses.length).toBeGreaterThan(0);
  });

  it("get_findings lists findings and malicious packages", async () => {
    const findings = await call(client, "get_findings", {
      project_id: target.projectId,
    });

    expect(findings["total"]).toBeGreaterThan(0);
    expect(findings["malicious_packages"]).toBeInstanceOf(Array);
    expect(findings["workspaces"]).toContain(".");
  });

  it("list_licenses lists the project's licenses", async () => {
    const { licenses } = (await call(client, "list_licenses", {
      project_id: target.projectId,
    })) as { licenses: unknown[] };

    expect(licenses.length).toBeGreaterThan(0);
  });

  it("list_dependencies finds an affected dependency", async () => {
    const name = target.dependency.slice(0, target.dependency.lastIndexOf("@"));
    const { total, dependencies } = (await call(client, "list_dependencies", {
      project_id: target.projectId,
      search: name,
    })) as {
      total: number;
      dependencies: { name: string; version: string }[];
    };

    expect(total).toBeGreaterThan(0);
    expect(
      dependencies.map(
        (dependency) => `${dependency.name}@${dependency.version}`,
      ),
    ).toContain(target.dependency);
  });

  it("get_vex states the project's vulnerabilities", async () => {
    const vex = (await call(client, "get_vex", {
      project_id: target.projectId,
      limit: 500,
    })) as {
      total: number;
      statements: { vulnerability: string; status: string }[];
    };

    expect(vex.total).toBeGreaterThan(0);
    expect(
      vex.statements.map((statement) => statement.vulnerability),
    ).toContain(target.vulnerabilityId);
  });

  it("explain_dependency explains an affected dependency", async () => {
    const explanation = await call(client, "explain_dependency", {
      project_id: target.projectId,
      dependency: target.dependency,
    });

    expect(
      `${String(explanation["name"])}@${String(explanation["version"])}`,
    ).toBe(target.dependency);
    expect(explanation["vulnerabilities"]).toContain(target.vulnerabilityId);
    expect(explanation["workspace"]).toBeTypeOf("string");
  });

  it("fix_next lists the organization's fixes", async () => {
    const { fixes } = (await call(client, "fix_next", { limit: 5 })) as {
      fixes: unknown[];
    };

    expect(fixes.length).toBeGreaterThan(0);
    expect(fixes.length).toBeLessThanOrEqual(5);
  });

  it("get_vulnerability lists the projects a finding affects", async () => {
    const vulnerability = (await call(client, "get_vulnerability", {
      vulnerability_id: target.vulnerabilityId,
    })) as { projects: { project_id: string }[] };

    expect(
      vulnerability.projects.map((project) => project.project_id),
    ).toContain(target.projectId);
  });

  it.skipIf(process.env["CODECLARITY_OTHER_TOKEN"] === undefined)(
    "refuses a read token of another organization",
    async () => {
      const outsider = await connect(process.env["CODECLARITY_OTHER_TOKEN"]);

      const result = await outsider.callTool({
        name: "get_findings",
        arguments: { project_id: target.projectId },
      });

      expect(result.isError).toBe(true);
      expect(JSON.stringify(result.content)).toMatch(/HTTP 40[13]/);
    },
  );
});
