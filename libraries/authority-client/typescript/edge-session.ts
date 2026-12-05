/** The installation the edge's session answer says this person can open. */
export interface EdgeInstallation {
  id: string;
  target: string;
  namespace?: string;
  moduleApiBase?: string;
}

export interface EdgeSession {
  personId: string;
  personDisplayName?: string;
  organizationId: string;
  organizationDisplayName?: string;
  moduleApiBase?: string;
  teamIds?: string[];
  castTeamId?: string;
  expiresAtUnix?: number;
  roles: string[];
  installations: EdgeInstallation[];
  refused: Record<string, string>;
}

async function refusal(response: Response): Promise<Error> {
  const body = await response.json().catch(() => undefined);
  return new Error(typeof body?.error === "string" ? body.error : `the sign-in edge answered ${response.status}`);
}

export async function readEdgeSession(response: Response): Promise<EdgeSession> {
  if (!response.ok) throw await refusal(response);
  const answer = await response.json();
  if (!answer || typeof answer.personId !== "string" || !answer.personId ||
      typeof answer.organizationId !== "string" || !answer.organizationId) {
    throw new Error("the sign-in edge returned a session without a person or organization");
  }
  return { ...answer, roles: answer.roles ?? [], installations: answer.installations ?? [], refused: answer.refused ?? {} };
}

/** A 401 requests sign-in. An unavailable authority is a failed session lookup. */
export async function currentEdgeSession(signal?: AbortSignal): Promise<EdgeSession | null> {
  const response = await fetch("/auth/session", { signal, cache: "no-store", credentials: "same-origin", mode: "same-origin" });
  return response.status === 401 ? null : readEdgeSession(response);
}

export async function endEdgeSession(): Promise<void> {
  const response = await fetch("/auth/sign-out", { method: "POST", credentials: "same-origin", mode: "same-origin" });
  if (!response.ok) throw await refusal(response);
}

export function edgeSignInLocation(pathname: string, search: string): string {
  return `/auth/sign-in?return=${encodeURIComponent(pathname + search)}`;
}
