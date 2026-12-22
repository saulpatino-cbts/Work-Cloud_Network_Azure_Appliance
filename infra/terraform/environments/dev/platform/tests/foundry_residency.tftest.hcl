mock_provider "azurerm" {}
mock_provider "azapi" {}
mock_provider "time" {}

variables {
  resource_group_name     = "rg-cna-residency-test"
  name_prefix             = "cna-residency-test"
  environment             = "dev"
  location                = "swedencentral"
  foundry_location        = "swedencentral"
  foundry_account_name    = "cna-residency-test"
  foundry_project_name    = "cna-residency-test"
  chat_deployment_enabled = true
}

run "standard_requires_a_supported_model_selection" {
  command = plan
  module {
    source = "../../../modules/ai"
  }
  expect_failures = [var.chat_deployment_sku_name]
}

run "standard_is_geography_restricted_default" {
  command = plan
  module {
    source = "../../../modules/ai"
  }
  variables {
    chat_model_name    = "gpt-5.1"
    chat_model_version = "2025-11-13"
  }
  assert {
    condition = (
      output.residency.workload_region == "swedencentral" &&
      output.residency.foundry_region == "swedencentral" &&
      output.residency.chat_deployment_sku == "Standard" &&
      output.residency.chat_model_version == "2025-11-13" &&
      output.residency.chat_version_upgrade == "NoAutoUpgrade" &&
      !output.residency.cross_region_authorized
    )
    error_message = "Standard must be the default and the residency output must reflect the planned deployment."
  }
}

run "embeddings_cannot_be_used_for_chat" {
  command = plan
  module {
    source = "../../../modules/ai"
  }
  variables {
    chat_model_name    = "text-embedding-3-small"
    chat_model_version = "1"
  }
  expect_failures = [var.chat_deployment_sku_name]
}

run "gpt_6_chat_pin_is_preserved" {
  command = plan
  module {
    source = "../../../modules/ai"
  }
  variables {
    chat_deployment_sku_name = "GlobalStandard"
    chat_model_name          = "gpt-6.1-sol"
    chat_model_version       = "2026-09-29"
  }
  assert {
    condition = (
      azurerm_cognitive_deployment.chat[0].model[0].name == "gpt-6.1-sol" &&
      azurerm_cognitive_deployment.chat[0].model[0].version == "2026-09-29"
    )
    error_message = "The planned chat deployment must retain the explicitly pinned GPT-6 model and version."
  }
}

run "gpt_5_6_chat_pin_is_preserved" {
  command = plan
  module {
    source = "../../../modules/ai"
  }
  variables {
    chat_deployment_sku_name = "GlobalStandard"
    chat_model_name          = "gpt-5.6-sol"
    chat_model_version       = "2026-07-09"
  }
  assert {
    condition = (
      azurerm_cognitive_deployment.chat[0].model[0].name == "gpt-5.6-sol" &&
      azurerm_cognitive_deployment.chat[0].model[0].version == "2026-07-09"
    )
    error_message = "The planned chat deployment must retain the explicitly pinned GPT-5.6 model and version."
  }
}

run "broader_sku_does_not_authorize_a_different_region" {
  command = plan
  module {
    source = "../../../modules/ai"
  }
  variables {
    foundry_location         = "eastus2"
    chat_deployment_sku_name = "GlobalStandard"
  }
  expect_failures = [azurerm_cognitive_account.foundry]
}

run "cross_region_and_global_sku_are_independent_opt_ins" {
  command = plan
  module {
    source = "../../../modules/ai"
  }
  variables {
    foundry_location           = "eastus2"
    chat_deployment_sku_name   = "GlobalStandard"
    foundry_allow_cross_region = true
  }
  assert {
    condition = (
      output.residency.foundry_region == "eastus2" &&
      output.residency.chat_deployment_sku == "GlobalStandard" &&
      azurerm_cognitive_deployment.chat[0].model[0].name == "gpt-5.4" &&
      azurerm_cognitive_deployment.chat[0].model[0].version == "2026-03-05"
    )
    error_message = "An explicit broader SKU can retain the legacy model; explicit region approval is separate."
  }
}

run "account_only_has_no_managed_chat_sku" {
  command = plan
  module {
    source = "../../../modules/ai"
  }
  variables {
    chat_deployment_enabled = false
  }
  assert {
    condition     = length(azurerm_cognitive_deployment.chat) == 0 && output.residency.chat_deployment_sku == null
    error_message = "An account-only deployment must not create or claim a model deployment."
  }
}
