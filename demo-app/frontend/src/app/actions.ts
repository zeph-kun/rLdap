"use server";

import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { BACKEND_URL, SESSION_COOKIE } from "@/lib/api";

export interface LoginState {
  error?: string;
  login?: string;
}

export async function login(_prev: LoginState, formData: FormData): Promise<LoginState> {
  const login = String(formData.get("login") ?? "").trim();
  const password = String(formData.get("password") ?? "");
  if (!login || !password) {
    return { error: "Saisissez votre identifiant et votre mot de passe.", login };
  }

  let res: Response;
  try {
    res = await fetch(`${BACKEND_URL}/auth/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ login, password }),
      cache: "no-store",
    });
  } catch {
    return { error: "Le backend ne répond pas.", login };
  }
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    return { error: typeof body.message === "string" ? body.message : "Connexion refusée.", login };
  }

  (await cookies()).set(SESSION_COOKIE, body.accessToken, {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    path: "/",
    maxAge: body.expiresIn,
  });
  redirect("/");
}

export async function logout() {
  (await cookies()).delete(SESSION_COOKIE);
  redirect("/login");
}
