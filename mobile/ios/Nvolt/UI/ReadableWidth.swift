import SwiftUI

/// Native iPad (rc2 item 23 B): in a regular-width window the lists and
/// forms keep a readable width (at most `maxWidth` points of content,
/// centered) instead of stretching rows across a 13-inch landscape screen.
/// Compact width (every iPhone, iPad Split View / Slide Over) is untouched:
/// the system's own list margins apply.
struct ReadableWidth: ViewModifier {
    var maxWidth: CGFloat = 720
    @Environment(\.horizontalSizeClass) private var sizeClass
    @State private var width: CGFloat = 0

    func body(content: Content) -> some View {
        Group {
            if sizeClass == .regular {
                // Applies to the scroll views (List, Form, ScrollView) inside.
                content.contentMargins(.horizontal, Self.margin(width: width, maxWidth: maxWidth), for: .scrollContent)
            } else {
                content
            }
        }
        .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { width = $0 }
    }

    /// Side margin that centers `maxWidth` of content in `width`; never less
    /// than the 20 pt of a regular-width inset list.
    static func margin(width: CGFloat, maxWidth: CGFloat) -> CGFloat {
        max(20, (width - maxWidth) / 2)
    }
}

extension View {
    func readableWidth(_ maxWidth: CGFloat = 720) -> some View { modifier(ReadableWidth(maxWidth: maxWidth)) }
}
