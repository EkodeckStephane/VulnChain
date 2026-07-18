import { NextRequest, NextResponse } from "next/server";

function decodeJWT(token: string): Record<string, unknown> | null {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return null;

    const feature = JSON.parse(
      atob(parts[1].replace(/-/g, "+").replace(/_/g, "/"))
    );

    if (feature.exp && feature.exp < Math.floor(Date.now() / 1000)) {
      return null;
    }

    return feature;
  } catch {
    return null;
  }
}

export function middleware(request: NextRequest) {
  const authToken = request.cookies.get("authToken")?.value;
  const feature = authToken ? decodeJWT(authToken) : null;

  if (!feature) {
    return NextResponse.redirect(new URL("/login", request.url));
  }

  if (feature.role !== "ADMIN") {
    return NextResponse.redirect(new URL("/login", request.url));
  }

  return NextResponse.next();
}

export const config = {
  matcher: ["/monitoring/internal-status"],
};
