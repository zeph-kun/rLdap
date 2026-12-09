import "server-only";
import { cache } from "react";
import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import type { Me } from "./types";

export const SESSION_COOKIE = "demo_session";
export const BACKEND_URL = process.env.BACKEND_URL ?? "http://127.0.0.1:3001";

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

/**
 * Appel du backend avec le jeton de la session (cookie httpOnly : le
 * navigateur ne voit jamais le jeton). Un 401 renvoie à la connexion :
 * jeton expiré, ou compte désactivé ou retiré du groupe d'accès depuis.
 */
export async function api<T>(path: string): Promise<T> {
  const token = (await cookies()).get(SESSION_COOKIE)?.value;
  if (!token) redirect("/login");
  const res = await fetch(`${BACKEND_URL}${path}`, {
    headers: { authorization: `Bearer ${token}` },
    cache: "no-store",
  });
  if (res.status === 401) redirect("/login?expired=1");
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new ApiError(res.status, typeof body.message === "string" ? body.message : res.statusText);
  }
  return res.json() as Promise<T>;
}

/** L'utilisateur courant, une seule fois par rendu (layout et page le partagent). */
export const getMe = cache(() => api<Me>("/auth/me"));
