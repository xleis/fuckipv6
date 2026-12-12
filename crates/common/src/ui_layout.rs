//! Shared responsive application-layout contract.
//!
//! The native and browser shells use this module for breakpoints, stable
//! primary-navigation semantics, region order, page command presentation,
//! object-detail presentation, and loading behavior. Rendering remains
//! platform-specific, but structural decisions cannot drift between Tauri,
//! WebUI, and the Android contract.

use std::collections::HashSet;
use std::sync::LazyLock;

use serde::Deserialize;

use crate::design_tokens::DIMENSIONS;

/// Ordered regions of the complete application shell. The order is also the
/// accessibility reading and keyboard traversal order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AppRegion {
    Sidebar,
    Topbar,
    Content,
}

impl AppRegion {
    pub const ALL: [Self; 3] = [Self::Sidebar, Self::Topbar, Self::Content];

    /// Stable DOM attribute value shared with the browser runtime.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sidebar => "sidebar",
            Self::Topbar => "topbar",
            Self::Content => "content",
        }
    }
}

/// Responsive layout classes. Boundaries are lower bounds and therefore use
/// `>=`; widths below the mobile breakpoint are mobile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutClass {
    Mobile,
    Compact,
    Desktop,
    Wide,
}

impl LayoutClass {
    pub const ALL: [Self; 4] = [Self::Mobile, Self::Compact, Self::Desktop, Self::Wide];

    pub const fn for_width(width_px: u16) -> Self {
        if width_px < DIMENSIONS.mobile_breakpoint_px {
            Self::Mobile
        } else if width_px < DIMENSIONS.navigation_breakpoint_px {
            Self::Compact
        } else if width_px < DIMENSIONS.detail_breakpoint_px {
            Self::Desktop
        } else {
            Self::Wide
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Mobile => "mobile",
            Self::Compact => "compact",
            Self::Desktop => "desktop",
            Self::Wide => "wide",
        }
    }
}

/// Navigation presentation selected by the responsive layout class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NavigationMode {
    BottomNavigation,
    MenuDrawer,
    Sidebar,
}

impl NavigationMode {
    pub const fn for_layout(layout: LayoutClass) -> Self {
        match layout {
            LayoutClass::Mobile => Self::BottomNavigation,
            LayoutClass::Compact => Self::MenuDrawer,
            LayoutClass::Desktop | LayoutClass::Wide => Self::Sidebar,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::BottomNavigation => "bottom-navigation",
            Self::MenuDrawer => "menu-drawer",
            Self::Sidebar => "sidebar",
        }
    }
}

/// How the page's action controls and active action workspace are presented.
///
/// Every page has at most one primary action. Secondary commands stay compact;
/// low-frequency and dangerous commands are disclosed from a grouped menu.
/// The active action itself is never a persistent side column.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionWorkspacePresentation {
    Dialog,
}

impl ActionWorkspacePresentation {
    pub const fn for_layout(_layout: LayoutClass) -> Self {
        Self::Dialog
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Dialog => "dialog",
        }
    }
}

/// Presentation for object inspection explicitly opened from content.
///
/// Object details never form an application-shell column. Narrow layouts use a
/// drawer and desktop layouts use a centered modal surface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectDetailPresentation {
    Drawer,
    Dialog,
}

impl ObjectDetailPresentation {
    pub const fn for_layout(layout: LayoutClass) -> Self {
        match layout {
            LayoutClass::Mobile | LayoutClass::Compact => Self::Drawer,
            LayoutClass::Desktop | LayoutClass::Wide => Self::Dialog,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Drawer => "drawer",
            Self::Dialog => "dialog",
        }
    }
}

/// One top-level product module and the manifest-backed pages reached through
/// its local tabs. This shape is serialized in `assets/ui-navigation.json` and
/// consumed unchanged by Tauri, React, and the browser component runtime.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct NavigationModule {
    pub id: String,
    pub label_key: String,
    pub default_page_id: String,
    /// Pages shown in the module's persistent page picker.
    pub page_ids: Vec<String>,
    /// Destinations reached through contextual links rather than the page picker.
    #[serde(default)]
    pub secondary_page_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct NavigationContract {
    schema_version: u32,
    modules: Vec<NavigationModule>,
}

const NAVIGATION_CONTRACT_JSON: &str = include_str!("../assets/ui-navigation.json");

static NAVIGATION_CONTRACT: LazyLock<NavigationContract> = LazyLock::new(|| {
    let contract: NavigationContract = serde_json::from_str(NAVIGATION_CONTRACT_JSON)
        .expect("embedded navigation contract must be valid JSON");
    assert_eq!(
        contract.schema_version, 1,
        "unsupported navigation contract schema"
    );
    assert_eq!(
        contract.modules.len(),
        5,
        "the product shell requires exactly five primary modules"
    );

    let mut module_ids = HashSet::new();
    let mut label_keys = HashSet::new();
    let mut page_ids = HashSet::new();
    for module in &contract.modules {
        assert!(
            module_ids.insert(module.id.as_str()),
            "duplicate navigation module id: {}",
            module.id
        );
        assert!(
            label_keys.insert(module.label_key.as_str()),
            "duplicate navigation label key: {}",
            module.label_key
        );
        assert!(
            !module.page_ids.is_empty(),
            "navigation module {} has no pages",
            module.id
        );
        assert!(
            module.page_ids.contains(&module.default_page_id),
            "navigation module {} default page {} is not in page_ids",
            module.id,
            module.default_page_id
        );
        for page_id in module.page_ids.iter().chain(&module.secondary_page_ids) {
            assert!(
                page_ids.insert(page_id.as_str()),
                "page {page_id} belongs to more than one primary module"
            );
        }
    }
    assert_eq!(
        page_ids.len(),
        14,
        "the first product release exposes exactly fourteen manifest pages"
    );
    contract
});

/// Canonical serialized navigation contract served to browser adapters.
pub const fn navigation_contract_json() -> &'static str {
    NAVIGATION_CONTRACT_JSON
}

/// The five ordered product modules used by every application shell.
pub fn navigation_modules() -> &'static [NavigationModule] {
    &NAVIGATION_CONTRACT.modules
}

/// Find the primary module owning a manifest page.
pub fn navigation_module_for_page(page_id: &str) -> Option<&'static NavigationModule> {
    navigation_modules().iter().find(|module| {
        module
            .page_ids
            .iter()
            .chain(&module.secondary_page_ids)
            .any(|candidate| candidate == page_id)
    })
}

/// Find one primary module by stable module id.
pub fn navigation_module(id: &str) -> Option<&'static NavigationModule> {
    navigation_modules().iter().find(|module| module.id == id)
}

/// Loading behavior shared by both surfaces.
pub const INITIAL_LOAD_USES_LAYOUT_MATCHING_SKELETON: bool = true;
pub const REFRESH_KEEPS_EXISTING_CONTENT: bool = true;
pub const ACTION_WORKSPACE_DOES_NOT_RESIZE_CONTENT: bool = true;
pub const OBJECT_DETAIL_DOES_NOT_CREATE_AN_ADDITIONAL_DESKTOP_COLUMN: bool = true;

/// Returns every base region in accessibility and keyboard traversal order.
/// Page commands and object details are transient surfaces inside the content
/// region rather than additional application-shell regions.
pub const fn app_regions() -> [AppRegion; 3] {
    AppRegion::ALL
}
