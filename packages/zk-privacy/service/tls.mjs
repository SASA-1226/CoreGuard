/**
 * TLS configuration loader for the CG-ZK/1 HTTP surface.
 *
 * Fail-closed rules:
 *   - TLS is off only when no TLS config is given.
 *   - If TLS is requested, both certificate and private key are required.
 *   - The minimum protocol version is TLSv1.2 or TLSv1.3; older versions are
 *     refused rather than silently accepted.
 *   - Client certificate authentication (mTLS) with rejection requires a CA.
 *   - PEM material is validated with Node's TLS context before the socket opens.
 *
 * Files are read from disk only at startup. Private key bytes are never included
 * in health responses, logs, or error messages.
 */

import { readFileSync } from "node:fs";
import { createSecureContext } from "node:tls";

export const TLS_MIN_VERSIONS = Object.freeze(["TLSv1.2", "TLSv1.3"]);

const tlsError = (message) => Object.assign(new Error(message), { code: "TLS_CONFIG_INVALID" });

function requirePem({ inline, path: filePath, label }) {
  if (typeof inline === "string" && inline.includes("-----BEGIN")) return inline;
  if (typeof filePath === "string" && filePath.trim().length > 0) {
    try {
      return readFileSync(filePath, "utf8");
    } catch {
      throw tlsError(`${label} file cannot be read: ${filePath}`);
    }
  }
  throw tlsError(`${label} is required when TLS is enabled`);
}

/**
 * Normalize and validate TLS options.
 * Returns null when TLS is disabled, otherwise `{ options, summary }`.
 */
export function loadTlsConfig(config) {
  if (config === undefined || config === null || config === false) return null;
  if (typeof config !== "object" || Array.isArray(config)) {
    throw tlsError("tls must be an object");
  }

  const cert = requirePem({ inline: config.cert, path: config.certPath, label: "TLS certificate" });
  const key = requirePem({ inline: config.key, path: config.keyPath, label: "TLS private key" });

  const minVersion = config.minVersion ?? "TLSv1.2";
  if (!TLS_MIN_VERSIONS.includes(minVersion)) {
    throw tlsError(`tls.minVersion must be one of ${TLS_MIN_VERSIONS.join(", ")}`);
  }

  const requestCert = config.requestCert === true;
  const rejectUnauthorized = requestCert ? config.rejectUnauthorized !== false : false;
  const ca =
    config.ca !== undefined || config.caPath !== undefined
      ? requirePem({ inline: config.ca, path: config.caPath, label: "TLS CA" })
      : undefined;
  if (requestCert && rejectUnauthorized && !ca) {
    throw tlsError("mTLS with client authentication requires ca or caPath");
  }

  const options = {
    key,
    cert,
    minVersion,
    requestCert,
    rejectUnauthorized,
    ...(ca ? { ca } : {}),
  };

  try {
    createSecureContext(options);
  } catch (error) {
    throw tlsError(`TLS material is invalid: ${error.message}`);
  }

  return {
    options,
    summary: {
      minVersion,
      clientAuth: requestCert ? (rejectUnauthorized ? "required" : "optional") : "none",
    },
  };
}
