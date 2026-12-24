output "launch_url" {
  description = "Canonical HTTPS address for Takos Analytics (explicit var.app_url when set, otherwise assigned Worker URL)."
  value       = var.app_url != "" ? var.app_url : trimsuffix(edge_worker.worker.url, "/")
}

output "app_url" {
  description = "Canonical Takos Analytics origin without trailing slash."
  value       = var.app_url != "" ? var.app_url : trimsuffix(edge_worker.worker.url, "/")
}

output "mcp_url" {
  description = "Streamable-HTTP MCP (2025-11-25) endpoint URL."
  value       = "${var.app_url != "" ? var.app_url : trimsuffix(edge_worker.worker.url, "/")}/mcp"
}

output "worker_name" {
  description = "Edge Worker Resource name."
  value       = edge_worker.worker.name
}

output "edge_resource_ids" {
  description = "Host-assigned Edge 2.0.0 Resource UIDs created for this Takos Analytics installation."
  value = {
    worker    = edge_worker.worker.id
    database  = edge_sqlite_database.database.id
    migration = edge_sqlite_migration.schema.id
  }
}
