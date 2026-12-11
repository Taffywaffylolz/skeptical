//! Visual preferences changed through SystemParametersInfo rather than the
//! registry. These are the exact settings behind the Performance Options dialog.

use crate::catalogue::entry::system_param;
use crate::model::{Category, Risk, SpiSetting, Tweak};

pub fn tweaks() -> Vec<Tweak> {
    let mut v = Vec::new();
    v.push(system_param(
        "win-param-ui-effects",
        "Turn off all UI effects",
        Category::Windows,
        SpiSetting::UIEffects,
        false,
        Risk::Low,
        "Windows stops animations, fades and shadow effects, which makes the interface feel immediate on slower hardware.",
        "This is the master switch used by the Performance Options dialog.",
    ));
    v.push(system_param(
        "win-param-window-animations",
        "Turn off window animations",
        Category::Windows,
        SpiSetting::ClientAreaAnimation,
        false,
        Risk::Low,
        "Minimising and restoring windows no longer animates.",
        "Windows draws the final state immediately.",
    ));
    v.push(system_param(
        "win-param-menu-animation",
        "Turn off menu animation",
        Category::Windows,
        SpiSetting::MenuAnimation,
        false,
        Risk::Low,
        "Menus appear instantly without a slide or fade.",
        "Keyboard and mouse navigation stay unchanged.",
    ));
    v.push(system_param(
        "win-param-combobox-animation",
        "Turn off combo box animation",
        Category::Windows,
        SpiSetting::ComboBoxAnimation,
        false,
        Risk::Low,
        "Drop-down lists open without animation.",
        "This affects classic Win32 lists in Settings and older applications.",
    ));
    v.push(system_param(
        "win-param-smooth-scroll",
        "Turn off smooth list scrolling",
        Category::Windows,
        SpiSetting::ListBoxSmoothScrolling,
        false,
        Risk::Low,
        "Long lists jump by whole rows instead of scrolling smoothly.",
        "It can reduce scrolling cost in very large lists.",
    ));
    v.push(system_param(
        "win-param-menu-fade",
        "Turn off menu fade",
        Category::Windows,
        SpiSetting::MenuFade,
        false,
        Risk::Low,
        "Menus do not fade in.",
        "A small visual change with no effect on menu content.",
    ));
    v.push(system_param(
        "win-param-selection-fade",
        "Turn off selection fade",
        Category::Windows,
        SpiSetting::SelectionFade,
        false,
        Risk::Low,
        "Menu selections and highlights change without fading.",
        "The selection remains visible; only the transition is removed.",
    ));
    v.push(system_param(
        "win-param-tooltip-animation",
        "Turn off tooltip animation",
        Category::Windows,
        SpiSetting::TooltipAnimation,
        false,
        Risk::Low,
        "Tooltips appear immediately instead of fading or sliding in.",
        "Tooltip text and timing are unchanged.",
    ));
    v.push(system_param(
        "win-param-caption-gradients",
        "Turn off window title gradients",
        Category::Windows,
        SpiSetting::GradientCaptions,
        false,
        Risk::Low,
        "Classic title bars use a flat colour.",
        "This setting only affects classic non-DWM title bars.",
    ));
    v.push(system_param(
        "win-param-drag-full-windows",
        "Show window contents while dragging",
        Category::Windows,
        SpiSetting::DragFullWindows,
        true,
        Risk::Low,
        "Windows show their content while you move them instead of a wire outline.",
        "This is the modern default and looks better during window moves.",
    ));
    v.push(system_param(
        "win-param-keyboard-cues",
        "Always show keyboard focus cues",
        Category::Windows,
        SpiSetting::KeyboardCues,
        true,
        Risk::Low,
        "Underlines and focus rectangles show which control has keyboard focus.",
        "An accessibility improvement that also helps keyboard navigation.",
    ));
    v.push(system_param(
        "win-param-screen-saver",
        "Turn off the screen saver",
        Category::Windows,
        SpiSetting::ScreenSaverActive,
        false,
        Risk::Low,
        "No screen saver starts, so the display is controlled only by the power plan.",
        "This avoids a sudden CPU or GPU load when a screen saver starts at an idle moment.",
    ));
    v.push(system_param(
        "win-param-font-smoothing",
        "Keep font smoothing enabled",
        Category::Windows,
        SpiSetting::FontSmoothing,
        true,
        Risk::Low,
        "ClearType text stays smooth and readable on LCD panels.",
        "Disabling font smoothing reduces visual quality for a negligible speed gain, so this entry keeps it on.",
    ));
    v
}
