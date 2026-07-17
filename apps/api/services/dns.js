import { lookup } from "node:dns/promises";

export async function checkDNS(hostname) {
  try {
    const results = await lookup(hostname, {
      all: true,
      verbatim: true,
    });

    return {
      success: true,
      addresses: [...new Set(results.map(r => r.address))]
    };
  } catch {
    return {
      success: false,
      addresses: []
    };
  }
}