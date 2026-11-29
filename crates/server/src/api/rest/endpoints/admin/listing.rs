//! What every list of the administration plane reads and answers alike: a
//! list that grows answers a page of the window asked for, one that a bound
//! on writes keeps short answers every item.

use actix_web::HttpResponse;
use api::{
    ClientSortKey, GroupSortKey, InitialTokenSortKey, Items, ListParameters, Page, RoleSortKey,
    Sort, SortDirection, SortKey, UserSortKey,
};
use saffui_core::authz::store::{GroupOrder, RoleOrder};
use saffui_core::clients::store::{ClientOrder, InitialTokenOrder, ListDirection, ListWindow};
use saffui_core::directory::store::PersonOrder;
use saffui_core::error::{ErrorCode, Failure};
use serde::Serialize;

/// The window asked for, bounded: a page past the ceiling is lowered to it.
///
/// # Errors
///
/// Returns [`ErrorCode::ListOffsetTooLarge`].
pub(super) fn bound_window(parameters: &ListParameters) -> Result<ListWindow, Failure> {
    ListWindow::bound(parameters.first, parameters.max)
        .ok_or_else(|| Failure::new(ErrorCode::ListOffsetTooLarge))
}

pub(super) fn is_counted(parameters: &ListParameters) -> bool {
    parameters.count.unwrap_or(false)
}

/// The order asked for among the keys `K` of the list.
///
/// # Errors
///
/// Returns [`ErrorCode::ListSortUnknown`].
pub(super) fn read_order<K: SortKey>(
    parameters: &ListParameters,
) -> Result<Option<Sort<K>>, Failure> {
    parameters
        .read_sort()
        .map_err(|_| Failure::new(ErrorCode::ListSortUnknown))
}

/// Refuses an order on a list that declares no key: whatever it names is
/// unknown to the list.
///
/// # Errors
///
/// Returns [`ErrorCode::ListSortUnknown`].
pub(super) fn refuse_order(parameters: &ListParameters) -> Result<(), Failure> {
    match parameters.sort {
        Some(_) => Err(Failure::new(ErrorCode::ListSortUnknown)),
        None => Ok(()),
    }
}

fn translate_direction(direction: SortDirection) -> ListDirection {
    match direction {
        SortDirection::Ascending => ListDirection::Ascending,
        SortDirection::Descending => ListDirection::Descending,
    }
}

pub(super) fn translate_client_order(sort: Option<Sort<ClientSortKey>>) -> ClientOrder {
    sort.map_or_else(ClientOrder::default, |sort| match sort.key {
        ClientSortKey::ClientId => ClientOrder::ClientId(translate_direction(sort.direction)),
    })
}

pub(super) fn translate_person_order(sort: Option<Sort<UserSortKey>>) -> PersonOrder {
    sort.map_or_else(PersonOrder::default, |sort| match sort.key {
        UserSortKey::Username => PersonOrder::Username(translate_direction(sort.direction)),
    })
}

pub(super) fn translate_role_order(sort: Option<Sort<RoleSortKey>>) -> RoleOrder {
    sort.map_or_else(RoleOrder::default, |sort| match sort.key {
        RoleSortKey::Name => RoleOrder::Name(translate_direction(sort.direction)),
    })
}

pub(super) fn translate_group_order(sort: Option<Sort<GroupSortKey>>) -> GroupOrder {
    sort.map_or_else(GroupOrder::default, |sort| match sort.key {
        GroupSortKey::Name => GroupOrder::Name(translate_direction(sort.direction)),
    })
}

pub(super) fn translate_initial_token_order(
    sort: Option<Sort<InitialTokenSortKey>>,
) -> InitialTokenOrder {
    sort.map_or_else(InitialTokenOrder::default, |sort| match sort.key {
        InitialTokenSortKey::CreatedAt => {
            InitialTokenOrder::CreatedAt(translate_direction(sort.direction))
        }
    })
}

/// A page of a list. Its `max` is the window applied: lower than the one
/// asked for past the ceiling, which the client compares.
pub(super) fn answer_page<T: Serialize>(
    window: ListWindow,
    items: Vec<T>,
    total: Option<u64>,
) -> HttpResponse {
    HttpResponse::Ok().json(Page {
        items,
        first: window.first,
        max: window.max,
        total,
    })
}

/// Every item of a list a bound on writes keeps short.
pub(super) fn answer_items<T: Serialize>(items: Vec<T>) -> HttpResponse {
    HttpResponse::Ok().json(Items { items })
}
