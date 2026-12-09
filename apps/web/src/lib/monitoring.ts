import * as Sentry from "@sentry/react";

const dsn = import.meta.env.VITE_SENTRY_DSN as string | undefined;

const SENSITIVE = new Set(["authorization", "cookie", "set-cookie", "x-api-key", "password", "token"]);

/**
 * Frontend error monitoring. Disabled unless VITE_SENTRY_DSN is set at build time.
 * Request headers that can carry credentials are removed before an event is sent.
 */
export function initMonitoring() {
  if (!dsn) return;
  Sentry.init({
    dsn,
    environment: (import.meta.env.VITE_SENTRY_ENVIRONMENT as string | undefined) ?? import.meta.env.MODE,
    tracesSampleRate: Number(import.meta.env.VITE_SENTRY_TRACES_SAMPLE_RATE ?? 0),
    sendDefaultPii: false,
    beforeSend(event) {
      if (event.request?.headers) {
        event.request.headers = Object.fromEntries(
          Object.entries(event.request.headers).map(([key, value]) => [key, SENSITIVE.has(key.toLowerCase()) ? "[redacted]" : value]),
        );
      }
      if (event.request) delete event.request.data;
      return event;
    },
  });
}
