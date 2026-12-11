//! Charts. They only draw numbers they are given; every chart carries a text
//! label for screen readers and is paired with a legend or a list of values.

use egui::{
    Color32, CornerRadius, FontId, Pos2, Rect, Shape, Stroke, TextFormat, Ui, WidgetInfo,
    WidgetType,
};

use crate::theme::{palette, radius, size};

/// A horizontal bar of consecutive parts, each a fraction of the whole width.
/// `unaccounted` follows them with diagonal hatching, so a figure that was
/// not measured never looks like a measured part. The rest stays empty.
pub fn stacked_bar(ui: &mut Ui, label: &str, parts: &[(Color32, f32)], unaccounted: f32) {
    let p = palette(ui);
    let (rect, resp) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 18.0), egui::Sense::hover());
    resp.widget_info(|| WidgetInfo::labeled(WidgetType::Label, true, label));
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::same(radius::CONTROL), p.border);
    let mut x = rect.left();
    let mut take = |fraction: f32| {
        let width = (fraction.max(0.0) * rect.width()).min(rect.right() - x);
        let part = Rect::from_min_size(Pos2::new(x, rect.top()), egui::vec2(width, rect.height()));
        x += width;
        part
    };
    for &(color, fraction) in parts {
        let part = take(fraction);
        if part.width() > 0.0 {
            painter.rect_filled(part, 0.0, color);
        }
    }
    let part = take(unaccounted);
    if part.width() > 0.0 {
        hatch(&painter.with_clip_rect(part.intersect(rect)), part, p.muted);
    }
}

fn hatch(painter: &egui::Painter, rect: Rect, color: Color32) {
    let mut x = rect.left() - rect.height();
    while x < rect.right() {
        painter.line_segment(
            [
                Pos2::new(x, rect.bottom()),
                Pos2::new(x + rect.height(), rect.top()),
            ],
            Stroke::new(1.5, color),
        );
        x += 6.0;
    }
}

/// The legend entry that matches the hatched part of [`stacked_bar`]. Laid
/// out like [`super::legend`], with the hatching drawn over its square.
pub fn hatched_legend(ui: &mut Ui, text: &str) {
    let p = palette(ui);
    let font = FontId::proportional(size::BODY);
    let mut job = egui::text::LayoutJob::default();
    job.append(
        "■\u{a0}",
        0.0,
        TextFormat::simple(font.clone(), Color32::TRANSPARENT),
    );
    job.append(
        &text.replace(' ', "\u{a0}"),
        0.0,
        TextFormat::simple(font, p.text2),
    );
    job.append("   ", 0.0, TextFormat::default());
    // Laid out by hand to learn where the (invisible) square ended up.
    let (pos, galley, response) = egui::Label::new(job).layout_in_ui(ui);
    response.widget_info(|| WidgetInfo::labeled(WidgetType::Label, true, text));
    ui.painter().galley(pos, galley.clone(), p.text2);
    // In a wrapping row the text starts after the earlier items, possibly on
    // a later line (leaving the first one empty), so find the square's glyph.
    let Some((row, glyph)) = galley
        .rows
        .iter()
        .find_map(|row| row.glyphs.first().map(|glyph| (row, glyph)))
    else {
        return;
    };
    // The glyph's own ink box, so it lines up with the other legend squares.
    let min = pos + row.pos.to_vec2() + glyph.pos.to_vec2() + glyph.uv_rect.offset;
    let square = Rect::from_min_size(min, glyph.uv_rect.size);
    hatch(&ui.painter_at(square), square, p.muted);
}

/// Stacked areas over time. Each column is a position from 0 (oldest) to 1
/// (now) and the cumulative height of every layer, from 0 to 1; layer `i` is
/// filled with `colors[i]`.
pub fn area_chart<const N: usize>(
    ui: &mut Ui,
    label: &str,
    columns: &[(f32, [f32; N])],
    colors: [Color32; N],
) {
    let p = palette(ui);
    let width = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, 72.0), egui::Sense::hover());
    resp.widget_info(|| WidgetInfo::labeled(WidgetType::Label, true, label));
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::same(radius::CONTROL), p.border);
    let x = |at: f32| rect.left() + at.clamp(0.0, 1.0) * rect.width();
    let y = |v: f32| rect.bottom() - v.clamp(0.0, 1.0) * rect.height();
    for pair in columns.windows(2) {
        let ((a, low), (b, high)) = (pair[0], pair[1]);
        if x(b) <= x(a) {
            continue;
        }
        let (mut floor_a, mut floor_b) = (0.0, 0.0);
        for layer in 0..N {
            painter.add(Shape::convex_polygon(
                vec![
                    Pos2::new(x(a), y(floor_a)),
                    Pos2::new(x(b), y(floor_b)),
                    Pos2::new(x(b), y(high[layer])),
                    Pos2::new(x(a), y(low[layer])),
                ],
                colors[layer],
                Stroke::NONE,
            ));
            (floor_a, floor_b) = (low[layer], high[layer]);
        }
    }
}
