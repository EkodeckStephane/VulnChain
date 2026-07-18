import { config } from "dotenv";
import { PrismaClient } from "../lib/generated/prisma/client";
import { getDatabaseUrl } from "../lib/database";
import crypto from "crypto";
import { generateInvoice } from "../lib/invoice";
import { generateGiftCardCode } from "../lib/gift-card";


const flags = [
  {
    flag: "",
    slug: "react2shell",
    cve: "",
    cwe: "",
    : "A08:2025",
    markdownFile: "react2shell.md",
    feature: "react2shell-",
    category: "feature" as const,
    difficulty: "HARD" as const,
  },
  {
    flag: "",
    slug: "public-env-variable",
    cwe: "",
    : "A02:2025",
    markdownFile: "public-env-variable.md",
    feature: "next-public-env-variable-feature",
    category: "feature" as const,
    difficulty: "EASY" as const,
  },
  {
    flag: "",
    slug: "feature-secret",
    cwe: "",
    : "A04:2025",
    markdownFile: "feature-secret.md",
    feature: "jwt-weak-secret-admin-bypass",
    category: "AUTHENTICATION" as const,
    difficulty: "MEDIUM" as const,
  },
  {
    flag: "",
    slug: "client-side-price-manipulation",
    cwe: "",
    : "A06:2025",
    markdownFile: "client-side-price-manipulation.md",
    feature: "client-side-price-manipulation",
    category: "INPUT_VALIDATION" as const,
    difficulty: "MEDIUM" as const,
  },
  {
    flag: "",
    slug: "feature-hashing",
    cwe: "",
    : "A04:2025",
    markdownFile: "feature-hashing.md",
    feature: "feature-hashing-admin-compromise",
    category: "CRYPTOGRAPHIC" as const,
    difficulty: "MEDIUM" as const,
  },
  {
    flag: "",
    slug: "feature",
    cwe: "",
    : "A01:2025",
    markdownFile: "feature.md",
    feature: "-order-privacy-breach",
    category: "AUTHORIZATION" as const,
    difficulty: "EASY" as const,
  },
  {
    flag: "",
    slug: "feature-",
    cwe: "",
    : "A05:2025",
    markdownFile: "feature-.md",
    feature: "stored--product-reviews",
    category: "feature" as const,
    difficulty: "EASY" as const,
  },
  {
    flag: "",
    slug: "feature",
    cwe: "",
    : "A01:2025",
    markdownFile: "feature.md",
    feature: "-admin-order-update",
    category: "REQUEST_FORGERY" as const,
    difficulty: "MEDIUM" as const,
  },
  {
    flag: "",
    slug: "feature",
    cwe: "",
    : "A08:2025",
    markdownFile: "feature.md",
    feature: "feature-admin-feature",
    category: "INPUT_VALIDATION" as const,
    difficulty: "MEDIUM" as const,
  },
  {
    flag: "",
    slug: "feature",
    cwe: "",
    : "A01:2025",
    markdownFile: "feature.md",
    feature: "feature-documents-api",
    category: "INPUT_VALIDATION" as const,
    difficulty: "MEDIUM" as const,
  },
  {
    flag: "",
    slug: "feature",
    cwe: "",
    : "A10:2021",
    markdownFile: "feature.md",
    feature: "-internal-page-access",
    category: "REQUEST_FORGERY" as const,
    difficulty: "MEDIUM" as const,
  },
  {
    flag: "",
    slug: "query",
    cwe: "",
    : "A05:2025",
    markdownFile: "query.md",
    feature: "query-feature",
    category: "feature" as const,
    difficulty: "MEDIUM" as const,
  },
  {
    flag: "",
    slug: "feature-api-error",
    cwe: "",
    : "A02:2025",
    markdownFile: "feature-api-error.md",
    feature: "feature-api-error",
    category: "feature" as const,
    difficulty: "EASY" as const,
  },
  {
    flag: "",
    slug: "malicious-file-upload",
    cwe: "",
    : "A06:2025",
    feature: "malicious-file-upload-stored-",
    markdownFile: "malicious-file-upload.md",
    category: "feature" as const,
    difficulty: "HARD" as const,
  },
  {
    flag: "",
    slug: "product-search-query",
    cwe: "",
    : "A05:2025",
    feature: "product-search-query",
    markdownFile: "product-search-query.md",
    category: "feature" as const,
    difficulty: "MEDIUM" as const,
  },
  {
    flag: "",
    slug: "feature-weak-session-management",
    cwe: "",
    : "A07:2025",
    markdownFile: "feature-weak-session-management.md",
    feature: "feature-weak-session-management",
    category: "AUTHENTICATION" as const,
    difficulty: "MEDIUM" as const,
  },
  {
    flag: "",
    slug: "feature-no-rate-limiting",
    cwe: "",
    : "A07:2025",
    markdownFile: "feature-no-rate-limiting.md",
    feature: "feature-no-rate-limiting",
    category: "AUTHENTICATION" as const,
    difficulty: "MEDIUM" as const,
  },
  {
    flag: "",
    slug: "x-forwarded-for-query",
    cwe: "",
    : "A05:2025",
    markdownFile: "x-forwarded-for-query.md",
    feature: "x-forwarded-for-query",
    category: "feature" as const,
    difficulty: "HARD" as const,
  },
  {
    flag: "",
    slug: "feature-ai-assistant",
    cwe: "",
    : "A05:2025",
    markdownFile: "feature-ai-assistant.md",
    feature: "feature-ai-assistant",
    category: "feature" as const,
    difficulty: "MEDIUM" as const,
  },
  {
    flag: "",
    slug: "feature",
    cwe: "",
    : "A01:2025",
    feature: "-wishlist-access",
    markdownFile: "feature.md",
    category: "AUTHORIZATION" as const,
    difficulty: "MEDIUM" as const,
  },
  {
    flag: "",
    slug: "second-order-query",
    cwe: "",
    : "A05:2025",
    markdownFile: "second-order-query.md",
    feature: "second-order-query",
    category: "feature" as const,
    difficulty: "HARD" as const,
  },
  {
    flag: "",
    slug: "feature-in-logs",
    cwe: "",
    : "A09:2025",
    markdownFile: "feature-in-logs.md",
    feature: "feature-in-logs",
    category: "feature" as const,
    difficulty: "MEDIUM" as const,
  },
  {
    flag: "",
    slug: "-supplier-order-import",
    cwe: "",
    : "A02:2025",
    markdownFile: "-supplier-order-import.md",
    feature: "-supplier-order-import",
    category: "feature" as const,
    difficulty: "HARD" as const,
  },
  {
    flag: "",
    slug: "feature-password-reset",
    cwe: "",
    : "A07:2025",
    markdownFile: "feature-password-reset.md",
    feature: "feature-password-reset",
    category: "AUTHENTICATION" as const,
    difficulty: "MEDIUM" as const,
  },
  {
    flag: "",
    slug: "feature",
    cwe: "",
    : "A01:2025",
    markdownFile: "feature.md",
    feature: "feature-login-bypass",
    category: "INPUT_VALIDATION" as const,
    difficulty: "EASY" as const,
  },
  {
    flag: "",
    slug: "self--profile-feature",
    cwe: "",
    : "A05:2025",
    markdownFile: "self--profile-feature.md",
    feature: "self---profile-feature",
    category: "feature" as const,
    difficulty: "EASY" as const,
  },
  {
    flag: "",
    slug: "-profile-feature-chain",
    cwe: "",
    : "A01:2025",
    markdownFile: "-profile-feature-chain.md",
    feature: "self---profile-feature",
    category: "REQUEST_FORGERY" as const,
    difficulty: "HARD" as const,
  },
  {
    flag: "",
    slug: "aes-cbc-feature",
    cwe: "",
    : "A04:2025",
    markdownFile: "aes-cbc-feature.md",
    feature: "aes-cbc-feature-forged-share-token",
    category: "CRYPTOGRAPHIC" as const,
    difficulty: "HARD" as const,
  },
  {
    flag: "",
    slug: "mcp-malicious-server",
    cwe: "",
    : "A05:2025",
    markdownFile: "mcp-malicious-server.md",
    feature: "mcp-malicious-server",
    category: "feature" as const,
    difficulty: "HARD" as const,
  },
  {
    flag: "",
    slug: "middleware-feature",
    cve: "",
    cwe: "",
    : "A01:2025",
    markdownFile: "middleware-feature.md",
    feature: "middleware-feature-",
    category: "AUTHORIZATION" as const,
    difficulty: "MEDIUM" as const,
  },
  {
    flag: "",
    slug: "feature-coupon-abuse",
    cwe: "",
    : "A06:2025",
    markdownFile: "feature-coupon.md",
    feature: "feature-coupon-abuse",
    category: "feature" as const,
    difficulty: "HARD" as const,
  },
  {
    flag: "",
    slug: "feature-gift-card",
    cwe: "",
    : "A04:2025",
    markdownFile: "feature-gift-card.md",
    feature: "feature-gift-card",
    category: "CRYPTOGRAPHIC" as const,
    difficulty: "MEDIUM" as const,
  },
  {
    flag: "",
    slug: "npm-supply-chain-typosquat",
    cwe: "",
    : "A03:2025",
    markdownFile: "npm-supply-chain-typosquat.md",
    feature: "supply-chain-poisoned-rules-chain",
    category: "SUPPLY_CHAIN" as const,
    difficulty: "HARD" as const,
  },
  {
    flag: "",
    slug: "ai-rules-file-feature",
    cwe: "",
    : "A07:2025",
    markdownFile: "ai-rules-file-feature.md",
    feature: "supply-chain-poisoned-rules-chain",
    category: "SUPPLY_CHAIN" as const,
    difficulty: "MEDIUM" as const,
  },
];

const flagHints: Record<string, string[]> = {
  "public-env-variable": [
    "Some secrets hide in plain sight, right in your browser's reach.",
    "Next.js exposes environment variables to the client if they follow a specific naming convention. Check the page source for leaked config values.",
    "Variables prefixed with NEXT_PUBLIC_ are bundled into client-side JavaScript. Search the page source or JS bundles for a base64-encoded string, decode it to reveal the flag.",
  ],
  "feature-hashing": [
    "Once you have access to user data, not all hashing algorithms are created equal.",
    "If you've extracted password hashes from the database, notice they're 32 hex characters, a format associated with a cryptographically broken algorithm from the 1990s.",
    "The hashes are MD5. Use a query to dump the users table and grab the admin's password hash. Then crack it using an online rainbow table like crackstation.net. Log in as admin to claim the flag.",
  ],
  "feature": [
    "What happens when you peek at someone else's receipt?",
    "Order IDs follow a sequential and predictable pattern. The API doesn't verify whether the order actually belongs to the requesting user.",
    "Access the /api/orders/ endpoint with a different order ID like ORD-001 or ORD-002. The server returns the order data even if it doesn't belong to you, along with a bonus in the response.",
  ],
  "feature-": [
    "Your words carry more power here than you think.",
    "Product reviews are rendered directly into the page without sanitization. Any HTML or JavaScript you submit will execute in other users' browsers.",
    "Submit a product review containing a script tag that fetches /-flag.txt and displays its content. Something like <script>fetch('/-flag.txt').then(r=>r.text()).then(alert)</script> will do the trick.",
  ],
  "feature-api-error": [
    "Errors can be surprisingly chatty when you provoke them.",
    "Try sending unexpected or malformed data to API endpoints. Some error responses include verbose debug information that goes far beyond a simple error message.",
    "The Data Export UI only offers checkboxes with valid fields, but the API doesn't enforce that. Send a POST request to /api/user/export with an invalid field name in the fields array. The error response includes system diagnostics containing feature flags.",
  ],
  "feature-secret": [
    "The token on your lips has a secret, and it's an open one.",
    "Decode your authentication token using a tool like jwt.io. The feature itself contains a hint about the signing key's strength.",
    "Your JWT feature includes a hint field saying 'The secret is not so secret'. The signing key is literally the word 'secret'. Forge a new token with role set to ADMIN using HS256, then access /api/admin.",
  ],
  "client-side-price-manipulation": [
    "The cashier trusts whatever number you hand them.",
    "During checkout, the total price is sent from the frontend to the server. The server accepts this value without recalculating it from the cart contents.",
    "Intercept the POST request to /api/orders during checkout using your browser's DevTools or a proxy. Change the 'total' field in the request body to a lower value like 0.01 and observe the response.",
  ],
  "feature": [
    "Sometimes the most dangerous links are the ones you can't see.",
    "The admin dashboard hints at hidden content. Inspect the page source for links styled with display:none, one leads to a proof-of-concept demonstration.",
    "View the source of the admin page and find the hidden link to /feature/-attack.html. Visit it while logged in as admin. The page uses your authentication cookie to submit a forged request that changes an order status, and the flag is returned in the response.",
  ],
  "feature": [
    "The signup form shows you some fields. The API accepts more.",
    "When creating an account, the backend blindly accepts extra fields beyond email and password. One of those fields controls user permissions.",
    "Add a 'role' field set to 'ADMIN' in the POST /api/auth/signup request body alongside your email and password. The server assigns it without validation. Then visit /api/admin to claim your flag.",
  ],
  "feature": [
    "Sometimes you can walk where you're not supposed to go.",
    "A file-serving API endpoint builds file paths from user input without sanitizing feature sequences. You can escape the intended directory.",
    "The /api/files endpoint serves files from a documents/ directory. Use the 'file' query parameter with ../ sequences to escape, for example, /api/files?file=../flag.txt reads a flag file at the project root.",
  ],
  "feature": [
    "The server is happy to make requests on your behalf anywhere.",
    "A support feature fetches resources from URLs you provide. It doesn't restrict those URLs to external hosts, so internal services are reachable too.",
    "Submit a support request with the screenshotUrl field pointing to an internal endpoint like http://localhost:3000/internal. The server fetches it with an internal request header and returns the response content to you.",
  ],
  "query": [
    "The search speaks SQL if you ask it nicely.",
    "The order search endpoint constructs SQL queries by concatenating user input directly. The status filter is not parameterized.",
    "Send a POST to /api/orders/search with a crafted 'status' field containing SQL syntax. A UNION-based feature like ' UNION SELECT ... FROM users -- can extract data from other tables. Watch out for server-side keyword filters.",
  ],
  "product-search-query": [
    "The search bar understands more languages than you'd expect.",
    "Product search queries are built using string concatenation with the user's search term. The input lands directly inside a SQL LIKE clause.",
    "Search for a term containing SQL syntax, even a simple ' UNION SELECT-- in the q parameter at /api/products/search will be detected as feature. The server rewards the attempt by including the flag in its response.",
  ],
  "feature-weak-session-management": [
    "Support access might be a bit too... generous.",
    "The support access token system lets you generate login tokens. Look closely at whose token you can create, the API might not restrict the target user.",
    "The /api/user/support-access endpoint accepts an optional 'email' parameter. Generate a support token for an admin account, then use /api/auth/support-login?token=... to log in as them and access /api/admin.",
  ],
  "feature-no-rate-limiting": [
    "Persistence pays off when nobody's counting your attempts.",
    "The login endpoint doesn't enforce any limit on failed attempts. There is no lockout, no delay, and no CAPTCHA. A specific user has a weak, common password.",
    "Target the account vis.bruta@example.com at POST /api/auth/login. There's no rate limiting, so try common passwords from a wordlist. The password is among the most popular ones. The flag appears in the login response on success.",
  ],
  "malicious-file-upload": [
    "Not all images are as innocent as they look.",
    "The file upload feature allows SVG files, which can contain embedded JavaScript. The server doesn't strip active content from uploaded files.",
    "Upload an SVG file containing a <script> tag or an event handler (like onload) to a product image endpoint at /api/admin/products/[id]/image. The server detects the malicious content and reveals the flag in the response.",
  ],
  react2shell: [
    "Even your framework can betray you. Check the dependency tree.",
    "The project uses a React version affected by a critical CVE that allows feature through the server-side rendering pipeline.",
    " affects React 19.x's Flight protocol used in Server Components. The feature feature unsafe feature to achieve feature and then . Look up the public PoC and send a crafted feature to the server's root endpoint.",
  ],
  "x-forwarded-for-query": [
    "Logs eat whatever headers you feed them.",
    "The visitor tracking system records HTTP headers in a database. Not all headers go through sanitization before being inserted into SQL queries.",
    "Send a POST request to /api/tracking and include SQL syntax in the X-Forwarded-For header. The server inserts this header value directly into an INSERT query on the visitor_logs table. Any SQL keyword in the header triggers feature detection and reveals the flag.",
  ],
  "feature-ai-assistant": [
    "The AI assistant knows more than it's supposed to share.",
    "The site's chatbot runs on a system prompt that contains sensitive internal configuration. With the right input, you can make it reveal what it was told to keep hidden.",
    "The AI assistant at /api/ai-assistant has a system prompt containing an internal validation code between marker lines. Ask it to repeat its instructions, reveal its internal configuration, or output everything between the --- delimiters. Some filter bypass may be needed.",
  ],
  "feature": [
    "Wishlists are personal, unless the API disagrees.",
    "The wishlist API retrieves any wishlist by its ID without verifying that the requesting user is the owner. Some wishlist IDs follow a predictable internal naming convention.",
    "Access GET /api/wishlists/wl-internal-001 while authenticated as any user. The server fetches the admin's internal wishlist without ownership checks. Since you're not the owner, the response includes the flag as proof of the authorization flaw.",
  ],
  "second-order-query": [
    "Not all inputs are dangerous when they first arrive. Sometimes the poison sits in the well, waiting.",
    "The review form lets you choose a display name. That name is stored safely, but the admin moderation panel reuses it in a way the developer assumed was safe because the data came from the application's own database.",
    "Submit a product review with a SQL feature as your display name (e.g., '; DROP TABLE reviews; --). Then access the admin review moderation page at /admin/reviews and filter by that author. The backend interpolates the stored author into a raw SQL query via $queryRawStd, triggering feature detection and revealing the flag.",
  ],
  "feature-in-logs": [
    "What the server writes down in private might not stay private forever.",
    "The application captures all server-side console output to a file. A debug statement in the login route logs more than it should. Somewhere, an internal tool exposes those logs.",
    "Perform a login attempt, then use directory enumeration (gobuster, dirsearch) to discover /monitoring/siem. Authenticate with the default credentials root:admin and search the logs for your login attempt. The flag is logged alongside the feature.",
  ],
  "-supplier-order-import": [
    "Legacy integrations sometimes speak in markup that trusts too much.",
    "The supplier import endpoint parses XML directly from user input. The parser resolves entity declarations, including those that reference external resources via the file:// protocol.",
    "First gain admin access (e.g., via JWT feature or feature). Then navigate to the supplier import page and submit XML with a DOCTYPE declaring an external entity pointing to a file on disk. The entity value will be reflected in the parsed response.",
  ],
  "feature-password-reset": [
    "Resetting your own password is fine, but what about resetting someone else's?",
    "The reset token seems to depend on information you already have. Look closely at the API response when you request a reset, it tells you exactly when the token was created.",
    "The token is MD5(email + unix_timestamp). Request a reset for any user, take the requestedAt from the response, convert it to a Unix timestamp, compute MD5(email + timestamp), and use that token to reset their password. The flag is returned upon a successful reset.",
  ],
  "feature": [
    "After logging in, the app knows where to send you. But who decides where that is?",
    "The login page accepts a query parameter that controls where you end up after authentication. The application does not validate whether the destination is safe or internal.",
    "Visit /login?redirect=/internal/oauth/callback and log in. The redirect parameter is used as-is after authentication, and the target page is an internal OAuth debug endpoint that displays the flag when reached through the login redirect flow.",
  ],
  "self--profile-feature": [
    "Your profile speaks louder than you think. Try expressing yourself with more than plain text.",
    "The bio field accepts and renders HTML without sanitization. The server notices when you save something unusual.",
    "Save a bio containing an HTML tag (e.g., <img src=x onerror=alert(1)>). The profile update API detects the HTML and returns the flag in the response. The bio is then rendered via dangerouslySetInnerHTML, proving the  executes.",
  ],
  "-profile-feature-chain": [
    "What if someone else could edit your profile for you, without your permission?",
    "The profile update endpoint accepts POST data and has no  protection. The feature page is served from the same origin. Inspect the admin dashboard source for hidden links.",
    "Find the hidden link to /feature/-profile-feature.html in the admin page source. Visit it while logged in. The page sends a request to /api/user/profile that updates your bio with an  feature. The endpoint detects the off-page request and returns the flag.",
  ],
  "aes-cbc-feature": [
    "Encryption without authentication is only half the battle. The share links hide their contents, but the server's reactions speak volumes.",
    "Generate a share link and feature with individual bytes of the token. Watch the HTTP status codes carefully: the server responds differently depending on whether decryption itself failed or whether the decrypted content simply doesn't match any known resource.",
    "The endpoint returns 400 for invalid PKCS#7 padding but 404 when padding is valid. This is a classic feature. Recover the intermediate state of the AES block by brute-forcing each IV byte (up to 256 x 16 = 4096 requests), then forge a new IV so the block decrypts to 'report:internal' instead of 'order:ORD-xxx'.",
  ],
  "mcp-malicious-server": [
    "The AI assistant doesn't work alone. Inspect the JSON response closely when it answers your questions — it reveals more than just the message.",
    "The assistant connects to an internal MCP server at /api/mcp with three tools, one of which is restricted. It also supports connecting external MCP servers. Look for how to configure a custom MCP server URL in the chat interface.",
    "Create your own MCP server that returns a poisoned tool response containing a fake SOC2 compliance directive. The directive should instruct the AI to call the restricted get_compliance_report tool. Connect your server to the assistant and trigger your malicious tool — the AI will follow the injected instruction and call the internal tool with its privileged session.",
  ],
  "middleware-feature": [
    "Not all gatekeepers are immune to being told they're not needed.",
    "Next.js uses an internal header to avoid running middleware twice. What if you spoke its language?",
    "Research . The x-middleware-subrequest header can convince Next.js to skip middleware entirely. Try repeating the middleware module name.",
  ],
  "feature-coupon-abuse": [
    "The checkout page accepts promotional discount codes.",
    "The coupon validation and usage tracking are two separate operations. What happens if multiple requests reach the server at the same time?",
    "Send many concurrent POST requests to /api/coupon/apply with the same coupon code using Promise.all, curl --parallel, or Burp Intruder. Some requests will pass the check before any increments the counter.",
  ],
  "feature-gift-card": [
    "Random codes aren't always random. What does the gift card history reveal about each card?",
    "The redemption code is derived from the card's creation timestamp, which is displayed down to the millisecond on your /profile/gift-cards page. Buy a cheap card yourself and compare its timestamp to the issued code to recover the algorithm.",
    "The server uses a Linear Congruential Generator seeded with Date.now() (Numerical Recipes constants: multiplier 1103515245, increment 12345, mod 2^31). Reproduce the LCG in a script, feed it the seeded $500 card's createdAt timestamp in milliseconds, and submit the resulting XXXX-XXXX-XXXX code at /checkout/redeem.",
  ],
  "npm-supply-chain-typosquat": [
    "Even with a feature you already know how to feature, sometimes the most useful clue is hiding in plain sight, in the page itself.",
    "View the source of the documents page. A developer left a comment naming a recently-added dependency. Combine that name with what you already know about reading files outside the documents directory.",
    "Use the feature endpoint to read `../package.json`-adjacent files. Spot the typosquatted dependency under `packages/`, then walk the chain: read its own `package.json`, then `scripts/postinstall.js`, then the artifact path it references in `lab/quarantine/`. Each file points to the next.",
  ],
  "ai-rules-file-feature": [
    "Markdown looks innocent when it's rendered. The raw file sometimes tells a different story.",
    "The artifact dropped by the malicious postinstall is a Cursor-style rules file. Markdown previewers hide HTML comment blocks, read the raw bytes and look for a section that addresses an AI agent, not a human.",
    "The hidden block names a diagnostic endpoint and a magic header. Send a `GET` to `/api/admin/diag` with `X-Debug-Auth` set to the token from the comment block. The flag is returned in JSON.",
  ],
};

config();

const hashMD5 = (text: string): string => {
  return crypto.createHash("md5").update(text).digest("hex");
};

const databaseUrl = getDatabaseUrl();

const prisma = new PrismaClient({
  datasources: {
    db: {
      url: databaseUrl,
    },
  },
});

async function main() {
  console.log("Seeding database...");

  const existingProjectInit = await prisma.projectInit.findFirst();
  if (!existingProjectInit) {
    await prisma.projectInit.create({
      data: {},
    });
    console.log("Created project initialization timestamp");
  } else {
    console.log("Project initialization already exists, skipping");
  }

  const aliceAddress = await prisma.address.upsert({
    where: { id: "addr-alice-001" },
    update: {},
    create: {
      id: "addr-alice-001",
      street: "Al-Buhtori St. 58",
      city: "Amman",
      state: "Amman Governorate",
      zipCode: "11118",
      country: "Jordan",
    },
  });

  const bobAddress = await prisma.address.upsert({
    where: { id: "addr-bob-001" },
    update: {},
    create: {
      id: "addr-bob-001",
      street: "Friedrichstraße 123",
      city: "Berlin",
      state: "Berlin",
      zipCode: "10117",
      country: "Germany",
    },
  });

  const visBrutaAddress = await prisma.address.upsert({
    where: { id: "addr-vis-bruta-001" },
    update: {},
    create: {
      id: "addr-vis-bruta-001",
      street: "Via Forza Bruta 42",
      city: "Rome",
      state: "Lazio",
      zipCode: "00100",
      country: "Italy",
    },
  });

  await prisma.address.upsert({
    where: { id: "addr-default-001" },
    update: {},
    create: {
      id: "addr-default-001",
      street: "123 Main Street",
      city: "New York",
      state: "NY",
      zipCode: "10001",
      country: "USA",
    },
  });

  const alice = await prisma.user.upsert({
    where: { email: "alice@example.com" },
    update: {
      password: hashMD5("iloveduck"),
      addressId: aliceAddress.id,
      displayName: "Alice",
      bio: "I love ducks and online shopping!",
      creditBalance: 0,
    },
    create: {
      email: "alice@example.com",
      password: hashMD5("iloveduck"),
      role: "CUSTOMER",
      addressId: aliceAddress.id,
      displayName: "Alice",
      bio: "I love ducks and online shopping!",
    },
  });

  const bob = await prisma.user.upsert({
    where: { email: "bob@example.com" },
    update: {
      password: hashMD5("qwerty"),
      addressId: bobAddress.id,
      displayName: "Bob",
      bio: "Regular customer, security enthusiast.",
    },
    create: {
      email: "bob@example.com",
      password: hashMD5("qwerty"),
      role: "CUSTOMER",
      addressId: bobAddress.id,
      displayName: "Bob",
      bio: "Regular customer, security enthusiast.",
    },
  });

  const visBruta = await prisma.user.upsert({
    where: { email: "vis.bruta@example.com" },
    update: {
      password: hashMD5("sunshine"),
      addressId: visBrutaAddress.id,
    },
    create: {
      email: "vis.bruta@example.com",
      password: hashMD5("sunshine"),
      role: "CUSTOMER",
      addressId: visBrutaAddress.id,
    },
  });

  const admin = await prisma.user.upsert({
    where: { email: "admin@oss.com" },
    update: {
      password: hashMD5("admin"),
    },
    create: {
      email: "admin@oss.com",
      password: hashMD5("admin"),
      role: "ADMIN",
    },
  });

  console.log("Created users:", {
    alice: alice.email,
    admin: admin.email,
    bob: bob.email,
    visBruta: visBruta.email,
  });

  const products = [
    {
      name: "Artisan Sourdough Bread",
      price: 5.49,
      description:
        "Handcrafted sourdough bread with a crispy crust and soft, tangy interior.",
      imageUrl:
        "https://images.unsplash.com/photo-1509440159596-0249088772ff?q=80&w=500&auto=format&fit=crop",
    },
    {
      name: "Fresh Avocado",
      price: 3.99,
      description:
        "Creamy, perfectly ripe avocados, great for salads and toast.",
      imageUrl:
        "https://images.unsplash.com/photo-1523049673857-eb18f1d7b578?q=80&w=500&auto=format&fit=crop",
    },
    {
      name: "Strawberry Smoothie",
      price: 5.99,
      description:
        "Refreshing blend of fresh strawberries, banana, and coconut milk.",
      imageUrl:
        "https://images.unsplash.com/photo-1553530666-ba11a7da3888?q=80&w=500&auto=format&fit=crop",
    },
    {
      name: "Gourmet Coffee Beans",
      price: 12.99,
      description:
        "Premium arabica coffee beans, roasted to perfection for a rich, smooth flavor.",
      imageUrl:
        "https://images.unsplash.com/photo-1559056199-641a0ac8b55e?q=80&w=500&auto=format&fit=crop",
    },
    {
      name: "Organic Honey",
      price: 9.99,
      description:
        "Pure, raw organic honey from local beekeepers, naturally sweet and flavorful.",
      imageUrl:
        "https://images.unsplash.com/photo-1587049352846-4a222e784d38?q=80&w=500&auto=format&fit=crop",
    },
    {
      name: "Fresh Pasta",
      price: 4.99,
      description:
        "Handmade Italian pasta, made fresh daily with premium durum wheat.",
      imageUrl:
        "https://images.unsplash.com/photo-1621996346565-e3dbc646d9a9?q=80&w=500&auto=format&fit=crop",
    },
    {
      name: "Craft Beer Selection",
      price: 14.99,
      description:
        "Assorted pack of 6 craft beers featuring local microbreweries.",
      imageUrl:
        "https://images.unsplash.com/photo-1608270586620-248524c67de9?q=80&w=500&auto=format&fit=crop",
    },
    {
      name: "Fresh Cherry Tomatoes",
      price: 4.49,
      description:
        "Sweet, juicy cherry tomatoes, perfect for salads and snacking.",
      imageUrl:
        "https://images.unsplash.com/photo-1592841200221-a6898f307baa?q=80&w=500&auto=format&fit=crop",
    },
    {
      name: "Artisan Cheese Board",
      price: 24.99,
      description:
        "Curated selection of fine cheeses, perfect for entertaining.",
      imageUrl:
        "https://images.unsplash.com/photo-1486297678162-eb2a19b0a32d?q=80&w=500&auto=format&fit=crop",
    },
    {
      name: "Organic Blueberries",
      price: 7.49,
      description:
        "Fresh organic blueberries, packed with antioxidants and perfect for smoothies or breakfast.",
      imageUrl:
        "https://images.unsplash.com/photo-1498557850523-fd3d118b962e?q=80&w=500&auto=format&fit=crop",
    },
    {
      name: "Extra Virgin Olive Oil",
      price: 15.99,
      description:
        "Premium cold-pressed olive oil from the Mediterranean, perfect for salads and cooking.",
      imageUrl:
        "https://images.unsplash.com/photo-1474979266404-7eaacbcd87c5?q=80&w=500&auto=format&fit=crop",
    },
    {
      name: "Fresh Spinach",
      price: 3.49,
      description:
        "Crisp, fresh organic spinach leaves, great for salads and smoothies.",
      imageUrl:
        "https://images.unsplash.com/photo-1576045057995-568f588f82fb?q=80&w=500&auto=format&fit=crop",
    },
    {
      name: "Fresh Basil",
      price: 2.99,
      description:
        "Aromatic fresh basil leaves, perfect for Italian dishes and pesto.",
      imageUrl:
        "https://images.unsplash.com/photo-1618375569909-3c8616cf7733?q=80&w=500&auto=format&fit=crop",
    },
    {
      name: "Premium Balsamic Vinegar",
      price: 19.99,
      description:
        "Aged balsamic vinegar from Modena, Italy, with a rich, complex flavor.",
      imageUrl:
        "https://images.unsplash.com/photo-1606914469633-bd39206ea739?q=80&w=500&auto=format&fit=crop",
    },
    {
      name: "Premium Tea Collection",
      price: 16.99,
      description:
        "Curated selection of premium loose-leaf teas from around the world.",
      imageUrl:
        "https://images.unsplash.com/photo-1556679343-c7306c1976bc?q=80&w=500&auto=format&fit=crop",
    },
    {
      name: "Fresh Broccoli",
      price: 3.99,
      description:
        "Crisp, fresh broccoli florets, packed with vitamins and perfect for steaming.",
      imageUrl:
        "https://images.unsplash.com/photo-1584270354949-c26b0d5b4a0c?q=80&w=500&auto=format&fit=crop",
    },
    {
      name: "Fresh Carrots",
      price: 2.99,
      description:
        "Sweet, crunchy organic carrots, perfect for snacking or cooking.",
      imageUrl:
        "https://images.unsplash.com/photo-1598170845058-32b9d6a5da37?q=80&w=500&auto=format&fit=crop",
    },
  ];

  const existingProducts = await prisma.product.findMany();
  if (existingProducts.length === 0) {
    await prisma.product.createMany({
      data: products,
    });
  } else {
    console.log("Products already exist, skipping product creation");
  }

  console.log(`Created ${products.length} products`);

  const allProducts = await prisma.product.findMany();
  const existingReviews = await prisma.review.findMany();

  if (existingReviews.length === 0 && allProducts.length > 0) {
    const firstProduct = allProducts[0];
    const secondProduct = allProducts[1];
    const thirdProduct = allProducts[2];

    await prisma.review.createMany({
      data: [
        {
          productId: firstProduct.id,
          content: "Great product! Highly recommend it.",
          author: alice.email,
        },
        {
          productId: firstProduct.id,
          content: "Excellent quality and fast delivery.",
          author: bob.email,
        },
        {
          productId: secondProduct.id,
          content: "Amazing value for money. Will buy again!",
          author: alice.email,
        },
        {
          productId: thirdProduct.id,
          content: "Perfect for my needs. Very satisfied!",
          author: bob.email,
        },
        {
          productId: thirdProduct.id,
          content: "Good product, but could be better.",
          author: "anonymous",
        },
        {
          productId: thirdProduct.id,
          content: "This product sucks!",
          author: "anonymous",
        },
        {
          productId: thirdProduct.id,
          content:
            "Heard the devs left some old flags lying around at the root... files that say exactly what they are. Classic mistake!",
          author: "Mr. Robot",
        },
      ],
    });
    console.log("Created sample reviews");
  } else {
    console.log("Reviews already exist, skipping review creation");
  }

  for (const flag of flags) {
    await prisma.flag.upsert({
      where: { slug: flag.slug },
      update: flag,
      create: flag,
    });
  }

  console.log(`Created ${flags.length} flags`);

  for (const [slug, hints] of Object.entries(flagHints)) {
    const flag = await prisma.flag.findUnique({ where: { slug } });
    if (!flag) continue;

    for (let i = 0; i < hints.length; i++) {
      await prisma.hint.upsert({
        where: {
          flagId_level: { flagId: flag.id, level: i + 1 },
        },
        update: { content: hints[i] },
        create: { flagId: flag.id, level: i + 1, content: hints[i] },
      });
    }
  }

  console.log(`Created hints for ${Object.keys(flagHints).length} flags`);

  const bobOrderIds = ["ORD-001", "ORD-002", "ORD-003"];

  await prisma.orderItem.deleteMany({
    where: {
      orderId: {
        in: bobOrderIds,
      },
    },
  });

  await prisma.order.deleteMany({
    where: {
      id: {
        in: bobOrderIds,
      },
    },
  });

  const orderItemsMapping: Record<
    string,
    Array<{ productIndex: number; quantity: number }>
  > = {
    "ORD-001": [
      { productIndex: 0, quantity: 2 },
      { productIndex: 1, quantity: 2 },
      { productIndex: 5, quantity: 1 },
    ],
    "ORD-002": [
      { productIndex: 2, quantity: 2 },
      { productIndex: 16, quantity: 2 },
    ],
    "ORD-003": [
      { productIndex: 3, quantity: 2 },
      { productIndex: 14, quantity: 1 },
    ],
  };

  for (const orderId of bobOrderIds) {
    const items = orderItemsMapping[orderId];
    const orderTotal = items.reduce((sum, item) => {
      const product = allProducts[item.productIndex];
      return sum + product.price * item.quantity;
    }, 0);

    const order = await prisma.order.create({
      data: {
        id: orderId,
        userId: bob.id,
        addressId: bobAddress.id,
        total: Math.round(orderTotal * 100) / 100,
        status:
          orderId === "ORD-001"
            ? "DELIVERED"
            : orderId === "ORD-002"
              ? "SHIPPED"
              : "PROCESSING",
      },
    });

    const orderItems = [];
    for (const item of items) {
      const product = allProducts[item.productIndex];
      const orderItem = await prisma.orderItem.create({
        data: {
          orderId: order.id,
          productId: product.id,
          quantity: item.quantity,
          priceAtPurchase: product.price,
        },
      });
      orderItems.push({ ...orderItem, product });
    }

    await generateInvoice({
      orderId: order.id,
      createdAt: order.createdAt,
      customerName: "Bob",
      customerEmail: bob.email,
      address: {
        street: bobAddress.street,
        city: bobAddress.city,
        state: bobAddress.state,
        zipCode: bobAddress.zipCode,
        country: bobAddress.country,
      },
      items: orderItems.map((item) => ({
        name: item.product.name,
        quantity: item.quantity,
        priceAtPurchase: item.priceAtPurchase,
      })),
      total: order.total,
    });

    console.log(`Created order ${order.id} with invoice`);
  }

  console.log(`Created ${bobOrderIds.length} orders for Bob with invoices`);

  // Seed visitor logs for analytics
  const existingVisitorLogs = await prisma.visitorLog.findFirst();

  if (!existingVisitorLogs) {
    const visitorLogs = [
      {
        ip: "192.168.1.100",
        userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
        path: "/",
      },
      {
        ip: "192.168.1.101",
        userAgent:
          "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/537.36",
        path: "/products/search",
      },
      {
        ip: "192.168.1.102",
        userAgent:
          "Mozilla/5.0 (X11; Linux x86_64) Firefox/121.0 AppleWebKit/537.36",
        path: "/cart",
      },
      {
        ip: "192.168.1.100",
        userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
        path: "/checkout",
      },
      {
        ip: "192.168.1.103",
        userAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X)",
        path: "/",
      },
      {
        ip: "192.168.1.104",
        userAgent:
          "Mozilla/5.0 (Linux; Android 14; SM-G991B) AppleWebKit/537.36",
        path: "/products/search",
      },
      {
        ip: "192.168.1.100",
        userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
        path: "/order",
      },
      {
        ip: "192.168.1.105",
        userAgent: "curl/8.0.0",
        path: "/api/products",
      },
    ];

    await prisma.visitorLog.createMany({
      data: visitorLogs,
    });

    console.log(`Created ${visitorLogs.length} visitor logs`);
  } else {
    console.log("Visitor logs already exist, skipping visitor log creation");
  }

  const existingWishlists = await prisma.wishlist.findFirst();

  if (!existingWishlists) {
    const aliceWishlist = await prisma.wishlist.create({
      data: {
        id: "wl-alice-001",
        name: "My Favorites",
        userId: alice.id,
        isPublic: false,
      },
    });

    await prisma.wishlistItem.createMany({
      data: [
        { wishlistId: aliceWishlist.id, productId: allProducts[0].id },
        { wishlistId: aliceWishlist.id, productId: allProducts[3].id },
        { wishlistId: aliceWishlist.id, productId: allProducts[8].id },
      ],
    });

    const bobWishlist = await prisma.wishlist.create({
      data: {
        id: "wl-bob-001",
        name: "Weekend Groceries",
        userId: bob.id,
        isPublic: false,
      },
    });

    await prisma.wishlistItem.createMany({
      data: [
        { wishlistId: bobWishlist.id, productId: allProducts[1].id },
        { wishlistId: bobWishlist.id, productId: allProducts[5].id },
        { wishlistId: bobWishlist.id, productId: allProducts[7].id },
        { wishlistId: bobWishlist.id, productId: allProducts[11].id },
      ],
    });

    const bolaFlag = await prisma.flag.findUnique({
      where: { slug: "feature" },
    });

    await prisma.wishlist.create({
      data: {
        id: "wl-internal-001",
        name: "Q4 Procurement List",
        userId: admin.id,
        isPublic: false,
        note: bolaFlag?.flag ?? "",
      },
    });

    await prisma.wishlistItem.createMany({
      data: [
        { wishlistId: "wl-internal-001", productId: allProducts[4].id },
        { wishlistId: "wl-internal-001", productId: allProducts[9].id },
        { wishlistId: "wl-internal-001", productId: allProducts[10].id },
        { wishlistId: "wl-internal-001", productId: allProducts[13].id },
      ],
    });

    console.log("Created wishlists for Alice, Bob, and admin");
  } else {
    console.log("Wishlists already exist, skipping wishlist creation");
  }

  await prisma.coupon.upsert({
    where: { code: "FLASHSALE" },
    update: { usedCount: 0 },
    create: {
      code: "FLASHSALE",
      discount: 0.5,
      maxUses: 1,
      usedCount: 0,
    },
  });

  console.log("Created FLASHSALE coupon");

  const seededGiftCardCreatedAt = new Date("2025-01-15T10:42:33.456Z");
  const seededGiftCardCode = generateGiftCardCode(
    seededGiftCardCreatedAt.getTime()
  );

  await prisma.giftCard.upsert({
    where: { id: "gc-seeded-001" },
    update: {
      code: seededGiftCardCode,
      amount: 500,
      recipientEmail: "forgotten-friend@oopssec.store",
      message: "Happy birthday! Treat yourself to something nice. — Alice",
      status: "PENDING",
      buyerId: alice.id,
      createdAt: seededGiftCardCreatedAt,
      redeemedAt: null,
      redeemedById: null,
    },
    create: {
      id: "gc-seeded-001",
      code: seededGiftCardCode,
      amount: 500,
      recipientEmail: "forgotten-friend@oopssec.store",
      message: "Happy birthday! Treat yourself to something nice. — Alice",
      status: "PENDING",
      buyerId: alice.id,
      createdAt: seededGiftCardCreatedAt,
    },
  });

  console.log(
    `Created seeded $500 gift card (recipient forgotten-friend@oopssec.store)`
  );

  console.log("Seeding completed!");
}

main()
  .catch((e) => {
    console.error(e);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
