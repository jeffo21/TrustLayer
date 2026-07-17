import { createServer } from "node:http";
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";

const PORT = 3001;

const suspiciousTerms = [
  "login",
  "verify",
  "verification",
  "secure",
  "security",
  "account",
  "support",
  "wallet",
  "crypto",
  "bonus",
  "gift",
  "payment",
];

const suspiciousEndings = [
  ".xyz",
  ".top",
  ".click",
  ".buzz",
  ".zip",
  ".mov",
];

function sendJson(response, statusCode, data) {
  response.writeHead(statusCode, {
    "Content-Type": "application/json",
  });

  response.end(JSON.stringify(data));
}

function normalizeUrl(value) {
  if (typeof value !== "string" || !value.trim()) {
    return null;
  }

  try {
    const trimmed = value.trim();

    const formatted =
      trimmed.startsWith("http://") || trimmed.startsWith("https://")
        ? trimmed
        : `https://${trimmed}`;

    const url = new URL(formatted);

    if (!["http:", "https:"].includes(url.protocol)) {
      return null;
    }

    return url;
  } catch {
    return null;
  }
}

function isPrivateIp(address) {
  if (isIP(address) === 4) {
    const parts = address.split(".").map(Number);
    const [first, second] = parts;

    return (
      first === 10 ||
      first === 127 ||
      first === 0 ||
      (first === 169 && second === 254) ||
      (first === 172 && second >= 16 && second <= 31) ||
      (first === 192 && second === 168)
    );
  }

  if (isIP(address) === 6) {
    const normalized = address.toLowerCase();

    return (
      normalized === "::1" ||
      normalized.startsWith("fc") ||
      normalized.startsWith("fd") ||
      normalized.startsWith("fe80:")
    );
  }

  return false;
}

function examineHostname(hostname) {
  const normalized = hostname.toLowerCase();
  const findings = [];
  let scoreAdjustment = 0;

  const matchedTerms = suspiciousTerms.filter((term) =>
    normalized.includes(term),
  );

  if (matchedTerms.length > 0) {
    scoreAdjustment -= Math.min(matchedTerms.length * 6, 18);

    findings.push({
      status: "warning",
      title: "Risk-related words detected",
      detail: `The hostname contains: ${matchedTerms.join(", ")}.`,
    });
  } else {
    findings.push({
      status: "success",
      title: "No obvious risk terms detected",
      detail: "The hostname does not contain common urgency or account-related words.",
    });
  }

  const suspiciousEnding = suspiciousEndings.find((ending) =>
    normalized.endsWith(ending),
  );

  if (suspiciousEnding) {
    scoreAdjustment -= 15;

    findings.push({
      status: "warning",
      title: "Higher-risk domain ending",
      detail: `The domain uses the ${suspiciousEnding} ending. This alone does not prove fraud.`,
    });
  }

  const substitutions = [
    { fake: "amaz0n", brand: "Amazon" },
    { fake: "paypa1", brand: "PayPal" },
    { fake: "micros0ft", brand: "Microsoft" },
    { fake: "g00gle", brand: "Google" },
    { fake: "faceb00k", brand: "Facebook" },
  ];

  const impersonation = substitutions.find(({ fake }) =>
    normalized.includes(fake),
  );

  if (impersonation) {
    scoreAdjustment -= 40;

    findings.push({
      status: "danger",
      title: "Possible brand impersonation",
      detail: `The hostname resembles ${impersonation.brand} using substituted characters.`,
    });
  }

  return {
    scoreAdjustment,
    findings,
  };
}

async function analyzeUrl(input) {
  const url = normalizeUrl(input);

  if (!url) {
    return {
      statusCode: 400,
      body: {
        error: "Enter a valid HTTP or HTTPS website address.",
      },
    };
  }

  if (
    url.hostname === "localhost" ||
    url.hostname.endsWith(".local") ||
    isIP(url.hostname)
  ) {
    return {
      statusCode: 400,
      body: {
        error: "Local and direct-IP addresses cannot be analyzed.",
      },
    };
  }

  const evidence = [];
  let score = 90;

  if (url.protocol === "https:") {
    evidence.push({
      status: "success",
      title: "HTTPS is enabled",
      detail: "The address requests an encrypted HTTPS connection.",
    });
  } else {
    score -= 25;

    evidence.push({
      status: "danger",
      title: "HTTPS is not enabled",
      detail: "Information sent to this address may not be encrypted.",
    });
  }

  let addresses = [];

  try {
    const dnsResults = await lookup(url.hostname, {
      all: true,
      verbatim: true,
    });

    addresses = [...new Set(dnsResults.map((result) => result.address))];

    const privateAddresses = addresses.filter(isPrivateIp);

    if (privateAddresses.length > 0) {
      return {
        statusCode: 400,
        body: {
          error: "This hostname resolves to a private or local network address.",
        },
      };
    }

    evidence.push({
      status: "success",
      title: "Domain resolves through DNS",
      detail: `Resolved to ${addresses.length} public IP address${
        addresses.length === 1 ? "" : "es"
      }.`,
    });
  } catch {
    score -= 45;

    evidence.push({
      status: "danger",
      title: "Domain did not resolve",
      detail: "No public DNS address could be found for this hostname.",
    });
  }

  const hostnameReview = examineHostname(url.hostname);

  score += hostnameReview.scoreAdjustment;
  evidence.push(...hostnameReview.findings);

  score = Math.max(5, Math.min(98, score));

  let riskLevel;
  let recommendation;

  if (score >= 70) {
    riskLevel = "Low Risk";
    recommendation =
      "No major warning signs were found in this preliminary scan. Continue using normal caution.";
  } else if (score >= 40) {
    riskLevel = "Moderate Risk";
    recommendation =
      "Some warning signs were found. Verify the website through a trusted source before continuing.";
  } else {
    riskLevel = "High Risk";
    recommendation =
      "Do not enter passwords, payment information, or personal details without further verification.";
  }

  return {
    statusCode: 200,
    body: {
      submittedUrl: url.href,
      hostname: url.hostname,
      protocol: url.protocol,
      addresses,
      score,
      riskLevel,
      recommendation,
      evidence,
      scannedAt: new Date().toISOString(),
      scanVersion: "0.1.0",
    },
  };
}

const server = createServer((request, response) => {
  if (request.method === "GET" && request.url === "/api/health") {
    sendJson(response, 200, {
      status: "ok",
      service: "trustlayer-api",
    });

    return;
  }

  if (request.method === "POST" && request.url === "/api/analyze-url") {
    let body = "";

    request.on("data", (chunk) => {
      body += chunk;

      if (body.length > 10_000) {
        request.destroy();
      }
    });

    request.on("end", async () => {
      try {
        const parsedBody = JSON.parse(body);
        const result = await analyzeUrl(parsedBody.url);

        sendJson(response, result.statusCode, result.body);
      } catch {
        sendJson(response, 400, {
          error: "The request body must contain valid JSON.",
        });
      }
    });

    return;
  }

  sendJson(response, 404, {
    error: "Route not found.",
  });
});

server.listen(PORT, () => {
  console.log(`TrustLayer API running at http://localhost:${PORT}`);
});