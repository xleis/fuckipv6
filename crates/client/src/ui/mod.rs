pub mod mode;
mod surface;

pub(crate) use surface::{acquire as acquire_surface, SurfaceLease, UiSurfaceKind};

pub use mode::{
    resolve_ui_mode, DisplayEnvironment, UiCapabilities, UiMode, UiModeError, UiModeRequest,
    UiModeResolution,
};
