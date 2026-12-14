variable "project_name" {
  description = "Unique resource-name prefix for this full-stack SQLite Worker app in the target Edge Space (3-52 lowercase ASCII letters, digits, or hyphens)."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,50}[a-z0-9]$", var.project_name))
    error_message = "project_name must be 3-52 lowercase letters, numbers, or hyphens, starting with a letter and ending with a letter or number."
  }
}

variable "worker_manifest_url" {
  description = "Public HTTPS URL of the immutable WorkerBundle/1.0.0 JSON manifest (direct HTTP 200, zero redirects, identity encoding)."
  type        = string
  nullable    = false

  validation {
    condition = (
      length(var.worker_manifest_url) <= 8192 &&
      can(regex("^https://[A-Za-z0-9][A-Za-z0-9.-]*\\.[A-Za-z0-9-]+(/[^?#[:space:]]*)?$", var.worker_manifest_url)) &&
      !can(regex("^https://[0-9]+(\\.[0-9]+){3}(/|$)", var.worker_manifest_url)) &&
      !can(regex("^https://[^/:?#]+\\.(localhost|local|internal|lan|home\\.arpa|test|invalid|example)(/|$)", lower(var.worker_manifest_url)))
    )
    error_message = "worker_manifest_url must be a public-DNS https URL with no port, credentials, query, or fragment."
  }
}

variable "worker_manifest_sha256" {
  description = "Lowercase 64-character hexadecimal SHA-256 digest of the WorkerBundle/1.0.0 JSON manifest bytes."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[0-9a-f]{64}$", var.worker_manifest_sha256))
    error_message = "worker_manifest_sha256 must be a 64-character lowercase hexadecimal SHA-256 digest."
  }
}

variable "schema_manifest_url" {
  description = "Public HTTPS URL of the immutable SQLiteMigrationSet/1.0.0 JSON manifest (direct HTTP 200, zero redirects, identity encoding)."
  type        = string
  nullable    = false

  validation {
    condition = (
      length(var.schema_manifest_url) <= 8192 &&
      can(regex("^https://[A-Za-z0-9][A-Za-z0-9.-]*\\.[A-Za-z0-9-]+(/[^?#[:space:]]*)?$", var.schema_manifest_url)) &&
      !can(regex("^https://[0-9]+(\\.[0-9]+){3}(/|$)", var.schema_manifest_url)) &&
      !can(regex("^https://[^/:?#]+\\.(localhost|local|internal|lan|home\\.arpa|test|invalid|example)(/|$)", lower(var.schema_manifest_url)))
    )
    error_message = "schema_manifest_url must be a public-DNS https URL with no port, credentials, query, or fragment."
  }
}

variable "schema_manifest_sha256" {
  description = "Lowercase 64-character hexadecimal SHA-256 digest of the SQLiteMigrationSet/1.0.0 JSON manifest bytes."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[0-9a-f]{64}$", var.schema_manifest_sha256))
    error_message = "schema_manifest_sha256 must be a 64-character lowercase hexadecimal SHA-256 digest."
  }
}

variable "database_binding_name" {
  description = "JavaScript env binding identifier for the SQLiteDatabase (default \"DB\")."
  type        = string
  default     = "DB"
  nullable    = false

  validation {
    condition     = can(regex("^[A-Za-z_$][A-Za-z0-9_$]{0,63}$", var.database_binding_name))
    error_message = "database_binding_name must be a valid JS identifier (1-64 characters)."
  }
}

variable "database_name_suffix" {
  description = "Resource name suffix for the SQLiteDatabase (<project_name>-<suffix>, default \"db\")."
  type        = string
  default     = "db"
  nullable    = false

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{0,40}$", var.database_name_suffix))
    error_message = "database_name_suffix must be a lowercase alphanumeric/hyphen suffix."
  }
}

variable "handlers" {
  description = "Set of Worker event handlers activated on this WorkerVersion (subset of fetch, scheduled, queue)."
  type        = set(string)
  default     = ["fetch"]
  nullable    = false

  validation {
    condition     = length(var.handlers) >= 1 && alltrue([for h in var.handlers : contains(["fetch", "scheduled", "queue"], h)])
    error_message = "handlers must contain 1 to 3 values from: fetch, scheduled, queue."
  }
}

variable "vars" {
  description = "Public non-secret environment variables encoded into WorkerVersion spec.vars_json. Never place secrets here."
  type        = map(any)
  default     = {}
  nullable    = false
}

variable "assets_manifest_url" {
  description = "Optional public HTTPS URL of an immutable StaticAssetBundle/1.0.0 JSON manifest. Must be paired with assets_manifest_sha256."
  type        = string
  default     = null

  validation {
    condition = var.assets_manifest_url == null || (
      length(var.assets_manifest_url) <= 8192 &&
      can(regex("^https://[A-Za-z0-9][A-Za-z0-9.-]*\\.[A-Za-z0-9-]+(/[^?#[:space:]]*)?$", var.assets_manifest_url)) &&
      !can(regex("^https://[0-9]+(\\.[0-9]+){3}(/|$)", var.assets_manifest_url)) &&
      !can(regex("^https://[^/:?#]+\\.(localhost|local|internal|lan|home\\.arpa|test|invalid|example)(/|$)", lower(var.assets_manifest_url)))
    )
    error_message = "assets_manifest_url must be null or a public-DNS https URL with no port, credentials, query, or fragment."
  }
}

variable "assets_manifest_sha256" {
  description = "Optional lowercase 64-character hexadecimal SHA-256 digest of the StaticAssetBundle/1.0.0 JSON manifest bytes."
  type        = string
  default     = null

  validation {
    condition     = var.assets_manifest_sha256 == null || can(regex("^[0-9a-f]{64}$", var.assets_manifest_sha256))
    error_message = "assets_manifest_sha256 must be null or a 64-character lowercase hexadecimal SHA-256 digest."
  }
}

variable "run_worker_first" {
  description = "When static assets are attached, invoke the Worker fetch handler before attempting static asset lookup."
  type        = bool
  default     = false
  nullable    = false
}

variable "not_found_handling" {
  description = "Static asset fallback when no file matches: \"single_page_application\" (default) or \"none\"."
  type        = string
  default     = "single_page_application"
  nullable    = false

  validation {
    condition     = contains(["single_page_application", "none"], var.not_found_handling)
    error_message = "not_found_handling must be \"single_page_application\" or \"none\"."
  }
}

variable "kv_bindings" {
  description = "Optional map of Worker env binding name to KV resource name suffix (e.g. { CACHE = \"cache\" } creates <project_name>-cache bound as env.CACHE)."
  type        = map(string)
  default     = {}
  nullable    = false

  validation {
    condition = alltrue([
      for k, v in var.kv_bindings :
      can(regex("^[A-Za-z_$][A-Za-z0-9_$]{0,63}$", k)) &&
      can(regex("^[a-z0-9][a-z0-9-]{0,40}$", v))
    ])
    error_message = "kv_bindings keys must be valid JS identifiers and values must be lowercase alphanumeric/hyphen suffixes."
  }
}

variable "bucket_bindings" {
  description = "Optional map of Worker env binding name to ObjectBucket resource name suffix (e.g. { MEDIA = \"media\" } creates <project_name>-media bound as env.MEDIA)."
  type        = map(string)
  default     = {}
  nullable    = false

  validation {
    condition = alltrue([
      for k, v in var.bucket_bindings :
      can(regex("^[A-Za-z_$][A-Za-z0-9_$]{0,63}$", k)) &&
      can(regex("^[a-z0-9][a-z0-9-]{0,40}$", v))
    ])
    error_message = "bucket_bindings keys must be valid JS identifiers and values must be lowercase alphanumeric/hyphen suffixes."
  }
}

variable "required_sensitive_vars" {
  description = "Names of Write-Only secret variables supplied via private_inputs_wo (uppercase ASCII identifiers, at most 64 names)."
  type        = set(string)
  default     = []
  nullable    = false

  validation {
    condition     = length(var.required_sensitive_vars) <= 64 && alltrue([for k in var.required_sensitive_vars : can(regex("^[A-Z][A-Z0-9_]{0,63}$", k))])
    error_message = "required_sensitive_vars must contain at most 64 uppercase ASCII identifiers matching ^[A-Z][A-Z0-9_]{0,63}$."
  }
}

variable "private_inputs_wo" {
  description = "Write-Only map of secret values matching required_sensitive_vars. Ephemeral and sensitive; never written to OpenTofu state."
  type        = map(string)
  default     = null
  sensitive   = true
  ephemeral   = true
}

variable "private_inputs_wo_version" {
  description = "Non-empty version tag paired with private_inputs_wo when required_sensitive_vars is non-empty. Bump to rotate secrets."
  type        = string
  default     = null
}

variable "cron_schedule" {
  description = "Optional five-field UTC cron expression for an edge_worker_cron_trigger (omit for $0 idle background cost)."
  type        = string
  default     = null
}
