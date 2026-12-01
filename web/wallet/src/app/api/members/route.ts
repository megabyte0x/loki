import { connection } from "next/server";
import { admitAttempt, clientAddress, refusal } from "@/lib/admission-limits";
import { readRegistrationBody, registerMember, rosterQuery, slots } from "@/lib/members";

export async function GET(req: Request) {
  await connection();
  const { status, body } = rosterQuery(new URL(req.url).searchParams, req.headers.get("authorization"), slots);
  return Response.json(body, { status, headers: { "Cache-Control": "no-store" } });
}

export async function POST(req: Request) {
  try {
    admitAttempt(clientAddress(req));
    const body = await readRegistrationBody(req);
    return Response.json({ member: await registerMember(body, new URL(req.url).origin) });
  } catch (error) {
    return refusal(error);
  }
}
