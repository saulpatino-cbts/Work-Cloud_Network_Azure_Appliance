locals {
  # Keep the existing model pin only for explicit broader-SKU deployments.
  # GPT-5.4 is not listed in the published Standard/Regional availability table.
  chat_model_name    = coalesce(var.chat_model_name, "gpt-5.4")
  chat_model_version = coalesce(var.chat_model_version, "2026-03-05")

  foundry_tags = {
    component = "foundry"
    region    = var.foundry_location
  }
}
