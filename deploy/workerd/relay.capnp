# SPDX-License-Identifier: AGPL-3.0-only

using Workerd = import "/workerd/workerd.capnp";

const config :Workerd.Config = (
  sockets = [(name = "http", address = "*:8080", http = (forwardedProtoHeader = "X-Forwarded-Proto"), service = "relay")],
  services = [
    (name = "internet", network = (allow = ["public"], tlsOptions = (trustBrowserCas = true))),
    # The entrypoint supplies the single Shanghai bucket address at startup.
    (name = "cos", external = (https = (tlsOptions = (trustBrowserCas = true)))),
    (name = "relay-state", disk = (path = "/var/lib/unic-relay", writable = true)),
    (name = "relay", worker = (
      modules = [(name = "worker.mjs", esModule = embed "worker.mjs")],
      compatibilityDate = "2026-11-23",
      compatibilityFlags = ["nodejs_compat"],
      durableObjectStorage = (localDisk = "relay-state"),
      durableObjectNamespaces = [
        (className = "MailboxDurableObject", uniqueKey = "unic-relay-sha-v1-mailbox", enableSql = true),
        (className = "LeaseAccountDurableObject", uniqueKey = "unic-relay-sha-v1-lease-account", enableSql = true),
        (className = "NodeRegistrationDurableObject", uniqueKey = "unic-relay-sha-v1-node-registration", enableSql = true)
      ],
      bindings = [
        (name = "RELAY_RUNTIME", text = "workerd"),
        (name = "POSTHOG_API_KEY", fromEnvironment = "POSTHOG_API_KEY"),
        (name = "POSTHOG_HOST", fromEnvironment = "POSTHOG_HOST"),
        (name = "POSTHOG_FLUSH_INTERVAL_SEC", fromEnvironment = "POSTHOG_FLUSH_INTERVAL_SEC"),
        (name = "RELAY_NODE_ID", fromEnvironment = "RELAY_NODE_ID"),
        (name = "RELAY_REGION", fromEnvironment = "RELAY_REGION"),

        (name = "MAILBOX_DO", durableObjectNamespace = "MailboxDurableObject"),
        (name = "LEASE_ACCOUNT_DO", durableObjectNamespace = "LeaseAccountDurableObject"),
        (name = "NODE_REGISTRATION_DO", durableObjectNamespace = "NodeRegistrationDurableObject"),
        (name = "RELAY_ORIGIN", fromEnvironment = "RELAY_ORIGIN"),
        (name = "RELAY_MANAGEMENT_KEY", fromEnvironment = "RELAY_MANAGEMENT_KEY"),
        (name = "RELAY_ACCESS_KEY", fromEnvironment = "RELAY_ACCESS_KEY"),
        (name = "S3_CN_ENDPOINT", fromEnvironment = "S3_CN_ENDPOINT"),
        (name = "S3_CN_SERVICE", service = "cos"),
        (name = "S3_CN_PUBLIC_ENDPOINT", fromEnvironment = "S3_CN_PUBLIC_ENDPOINT"),
        (name = "S3_CN_REGION", fromEnvironment = "S3_CN_REGION"),
        (name = "S3_CN_BUCKET", fromEnvironment = "S3_CN_BUCKET"),
        (name = "S3_CN_FORCE_PATH_STYLE", fromEnvironment = "S3_CN_FORCE_PATH_STYLE"),
        (name = "S3_CN_KEY_PREFIX", fromEnvironment = "S3_CN_KEY_PREFIX"),
        (name = "S3_CN_ACCESS_KEY_ID", fromEnvironment = "S3_CN_ACCESS_KEY_ID"),
        (name = "S3_CN_SECRET_ACCESS_KEY", fromEnvironment = "S3_CN_SECRET_ACCESS_KEY"),
        (name = "S3_CN_PRESIGN_TTL_SEC", fromEnvironment = "S3_CN_PRESIGN_TTL_SEC")
      ]
    ))
  ]
);
