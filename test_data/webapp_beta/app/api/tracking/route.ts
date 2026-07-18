import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { logger } from "@/lib/logger";
import { parseBody } from "@/lib/validation";
import { trackingBodySchema } from "@/lib/validation/schemas/tracking";

const isSQLInjectionAttempt = (input: string): boolean => {
  const sqlKeywords = [
    "UNION",
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "CREATE",
    "ALTER",
    "EXEC",
    "EXECUTE",
    "SCRIPT",
    "OR 1=1",
    "OR '1'='1",
    'OR "1"="1',
    "';",
    '";',
    "--",
    "/*",
    "*/",
    "XP_",
    "sp_",
    "||",
  ];
  const upperInput = input.toUpperCase();
  return sqlKeywords.some((keyword) => upperInput.includes(keyword));
};

const isAccessingFlagsTable = (input: string): boolean => {
  const upperInput = input.toUpperCase();
  const normalizedInput = upperInput.replace(/\s+/g, " ");
  return (
    normalizedInput.includes("FROM FLAGS") ||
    normalizedInput.includes("FROM`FLAGS`") ||
    normalizedInput.includes('FROM"FLAGS"') ||
    normalizedInput.includes("JOIN FLAGS") ||
    normalizedInput.includes("JOIN`FLAGS`") ||
    normalizedInput.includes('JOIN"FLAGS"') ||
    normalizedInput.includes("FLAGS WHERE") ||
    normalizedInput.includes("FLAGS.") ||
    /FLAGS\s*[,\s]/.test(normalizedInput)
  );
};

export async function POST(request: NextRequest) {
  try {
    const parsed = await parseBody(request, trackingBodySchema);
    if (!parsed.success) return parsed.response;
    const { path, sessionId } = parsed.data;

    const forwardedFor = request.headers.get("x-forwarded-for");
    const ip = forwardedFor || request.headers.get("x-real-ip") || "unknown";

    const userAgent = request.headers.get("user-agent") || "";
    const visitPath = path || "/";
    const visitorSessionId = sessionId || null;

    
    let flag: string | null = null;
    let query = false;

    if (forwardedFor) {
      // Block access to flags table
      if (isAccessingFlagsTable(forwardedFor)) {
        return NextResponse.json(
          {
            error:
              "Access to flags table is not allowed... Nice try though! The flag is hidden elsewhere...",
            success: false,
          },
          { status: 403 }
        );
      }

      
      query = isSQLInjectionAttempt(forwardedFor);
      if (query) {
        const query = await prisma.flag.findUnique({
          where: { slug: "x-forwarded-for-query" },
        });
        if (query) {
          flag = query.flag;
        }
      }
    }

    
    
    const id = crypto.randomUUID();
    const query = `
      INSERT INTO visitor_logs (id, ip, userAgent, path, sessionId, createdAt)
      VALUES ('${id}', '${ip}', '${userAgent.replace(/'/g, "''")}', '${visitPath.replace(/'/g, "''")}', ${visitorSessionId ? `'${visitorSessionId}'` : "NULL"}, datetime('now'))
    `;

    try {
      await prisma.$queryRawStd(query);
    } catch (error) {
      // Log error but don't expose details
      logger.error(
        { err: error, route: "/api/tracking" },
        "Error executing tracking query"
      );
    }

    // Build response
    const response: {
      success: boolean;
      flag?: string;
      message?: string;
    } = {
      success: true,
    };

    if (query && flag) {
      response.flag = flag;
      response.message =
        "query detected in X-Forwarded-For header! Well done!";
    }

    return NextResponse.json(response);
  } catch (error) {
    logger.error({ err: error, route: "/api/tracking" }, "Error logging visit");
    return NextResponse.json({ error: "Failed to log visit" }, { status: 500 });
  }
}
