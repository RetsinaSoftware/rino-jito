use {
    crate::admin_rpc_service,
    clap::{App, Arg, ArgMatches, SubCommand},
    jsonrpc_core_client::TypedClient,
    solana_clap_utils::input_validators::is_parsable,
    solana_core::mev::{MevGateStatus, MevGateUpdate},
    std::path::Path,
};

pub fn set_command<'a>() -> App<'a, 'a> {
    SubCommand::with_name("set-mev-gate")
        .about("Update live MEV bounded market-gate configuration via admin RPC")
        .arg(
            Arg::with_name("wait_us")
                .long("wait-us")
                .value_name("US")
                .takes_value(true)
                .validator(is_parsable::<u64>)
                .help("Hard maximum wait in microseconds (0 disables wait; clamped <= 10000)"),
        )
        .arg(
            Arg::with_name("decision_wait_us")
                .long("decision-wait-us")
                .value_name("US")
                .takes_value(true)
                .validator(is_parsable::<u64>)
                .help("Initial decision wait in microseconds (0 uses wait-us; clamped <= wait-us)"),
        )
        .arg(
            Arg::with_name("batch_split")
                .long("batch-split")
                .value_name("BOOL")
                .takes_value(true)
                .validator(is_parsable::<bool>)
                .help("Enable or disable intrabatch split (true/false)"),
        )
        .arg(
            Arg::with_name("slot_budget_us")
                .long("slot-budget-us")
                .value_name("US")
                .takes_value(true)
                .validator(is_parsable::<u64>)
                .help("Per-slot cumulative wait budget in microseconds (clamped <= 50000)"),
        )
        .arg(
            Arg::with_name("min_slot_remaining_ms")
                .long("min-slot-remaining-ms")
                .value_name("MS")
                .takes_value(true)
                .validator(is_parsable::<u64>)
                .help("Minimum remaining slot time in milliseconds (clamped >= 20)"),
        )
        .arg(
            Arg::with_name("dry_run")
                .long("dry-run")
                .value_name("BOOL")
                .takes_value(true)
                .validator(is_parsable::<bool>)
                .help("Enable or disable dry-run observation mode (true/false)"),
        )
        .arg(
            Arg::with_name("disable")
                .long("disable")
                .takes_value(false)
                .conflicts_with_all(&["wait_us", "batch_split"])
                .help("Immediately disarm market gate (wait-us=0, batch-split=false)"),
        )
}

pub fn get_command<'a>() -> App<'a, 'a> {
    SubCommand::with_name("get-mev-gate")
        .about("Show live MEV bounded market-gate configuration and status via admin RPC")
}

pub fn parse_update(matches: &ArgMatches) -> Result<MevGateUpdate, Box<dyn std::error::Error>> {
    let mut update = MevGateUpdate {
        wait_us: matches.value_of("wait_us").map(str::parse).transpose()?,
        decision_wait_us: matches
            .value_of("decision_wait_us")
            .map(str::parse)
            .transpose()?,
        batch_split: matches
            .value_of("batch_split")
            .map(str::parse)
            .transpose()?,
        slot_budget_us: matches
            .value_of("slot_budget_us")
            .map(str::parse)
            .transpose()?,
        min_slot_remaining_ms: matches
            .value_of("min_slot_remaining_ms")
            .map(str::parse)
            .transpose()?,
        dry_run: matches.value_of("dry_run").map(str::parse).transpose()?,
    };
    if matches.is_present("disable") {
        update.wait_us = Some(0);
        update.batch_split = Some(false);
    }
    Ok(update)
}

pub fn execute_set(
    subcommand_matches: &ArgMatches,
    ledger_path: &Path,
) -> crate::commands::Result<()> {
    let update = parse_update(subcommand_matches)?;
    let status: MevGateStatus = admin_rpc_service::runtime().block_on(async {
        let client = admin_rpc_service::connect_as::<TypedClient>(ledger_path).await?;
        client
            .call_method("setMevGate", "MevGateStatus", (update,))
            .await
    })?;
    println!(
        "{}",
        serde_json::to_string_pretty(&status).map_err(Box::<dyn std::error::Error>::from)?
    );
    Ok(())
}

pub fn execute_get(
    _subcommand_matches: &ArgMatches,
    ledger_path: &Path,
) -> crate::commands::Result<()> {
    let status: MevGateStatus = admin_rpc_service::runtime().block_on(async {
        let client = admin_rpc_service::connect_as::<TypedClient>(ledger_path).await?;
        client.call_method("getMevGate", "MevGateStatus", ()).await
    })?;
    println!(
        "{}",
        serde_json::to_string_pretty(&status).map_err(Box::<dyn std::error::Error>::from)?
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_set_mev_gate_args() {
        let matches = set_command().get_matches_from([
            "set-mev-gate",
            "--wait-us",
            "2500",
            "--decision-wait-us",
            "800",
            "--batch-split",
            "true",
            "--slot-budget-us",
            "30000",
            "--min-slot-remaining-ms",
            "40",
            "--dry-run",
            "false",
        ]);
        let update = parse_update(&matches).unwrap();
        assert_eq!(
            update,
            MevGateUpdate {
                wait_us: Some(2500),
                decision_wait_us: Some(800),
                batch_split: Some(true),
                slot_budget_us: Some(30000),
                min_slot_remaining_ms: Some(40),
                dry_run: Some(false),
            }
        );

        let dis = set_command().get_matches_from(["set-mev-gate", "--disable"]);
        let update = parse_update(&dis).unwrap();
        assert_eq!(update.wait_us, Some(0));
        assert_eq!(update.batch_split, Some(false));
    }
}
