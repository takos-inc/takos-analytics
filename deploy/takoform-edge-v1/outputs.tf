output "launch_url" {
  description = "Canonical HTTPS address for Takos Analytics (explicit var.app_url when set, otherwise assigned WorkerEndpoint)."
  value       = var.app_url != "" ? var.app_url : module.app.app_url
}

output "app_url" {
  description = "Canonical Takos Analytics origin without trailing slash."
  value       = var.app_url != "" ? var.app_url : module.app.app_url
}

output "mcp_url" {
  description = "Streamable-HTTP MCP (2025-11-25) endpoint URL."
  value       = "${var.app_url != "" ? var.app_url : module.app.app_url}/mcp"
}

output "worker_name" {
  description = "Portable Edge ModuleWorker name."
  value       = module.app.worker_name
}

output "edge_resource_ids" {
  description = "Host-issued Edge 1.0.0 resource UIDs created for this Takos Analytics installation."
  value       = module.app.edge_resource_ids
}
