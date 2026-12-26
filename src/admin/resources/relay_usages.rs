use halogen::form::Form;
use halogen::table::{Table, TextColumn};

use crate::models::RelayUsage;
use crate::policies::RelayUsagePolicy;

/// Read-only log of recent proxy requests shown in the panel.
#[halogen::resource(
    model = RelayUsage,
    policy = RelayUsagePolicy,
    record_title_attribute = RelayUsage::host,
    slug = "usage"
)]
impl halogen::ResourceHooks for RelayUsageResource {
    fn form(form: Form<RelayUsage>) -> Form<RelayUsage> {
        form
    }

    fn table(table: Table<RelayUsage>) -> Table<RelayUsage> {
        table
            .filters((halogen::table::TernaryFilter::new(RelayUsage::allowed),))
            .columns((
                TextColumn::new(RelayUsage::created_at).label("Time").sortable(),
                TextColumn::new(RelayUsage::key_name).label("Key").searchable(),
                TextColumn::new(RelayUsage::method).label("Method"),
                TextColumn::new(RelayUsage::host).searchable(),
                TextColumn::new(RelayUsage::port).label("Port"),
                TextColumn::new(RelayUsage::allowed).label("Allowed"),
                TextColumn::new(RelayUsage::reason).label("Reason"),
                TextColumn::new(RelayUsage::bytes_in).label("Bytes in"),
                TextColumn::new(RelayUsage::bytes_out).label("Bytes out"),
            ))
    }
}
