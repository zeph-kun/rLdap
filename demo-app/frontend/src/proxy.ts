import { NextResponse, type NextRequest } from "next/server";

// Contrôle optimiste : sans cookie de session, inutile de rendre la page.
// La vraie vérification est faite par le backend à chaque appel.
export function proxy(request: NextRequest) {
  if (!request.cookies.has("demo_session")) {
    return NextResponse.redirect(new URL("/login", request.url));
  }
  return NextResponse.next();
}

export const config = {
  matcher: ["/((?!login|_next/|favicon.ico).*)"],
};
