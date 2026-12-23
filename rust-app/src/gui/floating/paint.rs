//! 使用 EXE 的蓝底金锁资源绘制带断开标记的透明窗口。只在状态改变时重绘。
use super::{Pos, WorkArea};
use std::ptr::{null, null_mut};
use windows_sys::Win32::{
    Foundation::{HWND, POINT, SIZE},
    Graphics::Gdi::*,
    System::LibraryLoader::GetModuleHandleW,
    UI::WindowsAndMessaging::*,
};

// DIB 为预乘 BGRA。圆形白边在深浅色壁纸上都可见，角标随操作结果短暂变化。
fn decorate(pixels: &mut [[u8; 4]], side: usize, result: Option<u32>, docked: bool) {
    let scale = 52.0 / side as f32;
    for (i, pixel) in pixels.iter_mut().enumerate() {
        let x = (i % side) as f32 * scale + scale / 2.;
        let y = (i / side) as f32 * scale + scale / 2.;
        let base = std::mem::take(pixel);
        let mut mix = |color: [u8; 4], distance: f32| {
            let a = (distance / scale + 0.5).clamp(0., 1.);
            for (v, c) in pixel.iter_mut().zip(color) {
                *v = (*v as f32 * (1. - a) + c as f32 * a).round() as u8;
            }
        };
        if docked {
            // 收起时显示完整的小拉手。展开后的圆形仍覆盖拉手，悬停时不会反复收起。
            let x = x.min(50. - x);
            let d = (x - 9.5).hypot(((y - 25.).abs() - 9.).max(0.));
            mix([255; 4], 5.8 - d);
            mix([140, 63, 28, 255], 4.8 - d);
            mix([66, 197, 247, 255], 1.4 - d);
            continue;
        }
        let radius = (x - 25.).hypot(y - 25.);
        mix([255; 4], 24. - radius);
        mix(base, 22.5 - radius);
        let (x, y) = (x - 40., y - 40.);
        let d = x.hypot(y);
        mix([255; 4], 11. - d);
        let (fill, mark) = match result {
            None => ([71, 62, 216, 255], 1.2 - (x.abs() - y.abs()).abs() * 0.707),
            Some(0) => ([130, 104, 81, 255], 1.2 - y.abs()),
            Some(_) => (
                [106, 145, 14, 255],
                1.2 - (y - 3. + (x + 1.5).abs()).abs() * 0.707,
            ),
        };
        mix(fill, 9.5 - d);
        mix([255; 4], mark.min(5.4 - d));
    }
}

pub(super) fn render(
    hwnd: HWND,
    [x, y]: Pos,
    area: WorkArea,
    side: i32,
    hot: bool,
    result: Option<u32>,
) -> bool {
    // 贴屏幕边缘时只显示一个窄边，始终留在本屏的工作区内，避免挡住相邻显示器。
    let docked = !hot && result.is_none() && (x == area[0] || x + side == area[2]);
    let cut = if docked { side * 2 / 3 } else { 0 };
    let src = POINT {
        x: if x == area[0] { 0 } else { cut },
        y: 0,
    };
    let dst = POINT { x: x + src.x, y };
    let size = SIZE {
        cx: side - cut,
        cy: side,
    };
    let blend = BLENDFUNCTION {
        BlendOp: AC_SRC_OVER as u8,
        BlendFlags: 0,
        SourceConstantAlpha: if hot || result.is_some() { 255 } else { 200 },
        AlphaFormat: AC_SRC_ALPHA as u8,
    };
    let info = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: side,
            biHeight: -side,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            ..Default::default()
        },
        ..Default::default()
    };
    // SAFETY: 每次只操作当前线程临时创建的 DIB，恢复 DC 后按创建顺序的逆序释放。
    unsafe {
        let dc = CreateCompatibleDC(null_mut());
        if dc.is_null() {
            return false;
        }
        let mut bits = null_mut();
        let bitmap = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
        if bitmap.is_null() {
            DeleteDC(dc);
            return false;
        }
        if bits.is_null() {
            DeleteObject(bitmap);
            DeleteDC(dc);
            return false;
        }
        let count = (side * side) as usize;
        std::ptr::write_bytes(bits.cast::<u32>(), 0, count);
        let old = SelectObject(dc, bitmap);
        let icon = LoadImageW(
            GetModuleHandleW(null()),
            1usize as _,
            IMAGE_ICON,
            side,
            side,
            LR_DEFAULTCOLOR,
        );
        let ok = !old.is_null()
            && !icon.is_null()
            && DrawIconEx(dc, 0, 0, icon, side, side, 0, null_mut(), DI_NORMAL) != 0
            && GdiFlush() != 0;
        if !icon.is_null() {
            DestroyIcon(icon);
        }
        let shown = if ok {
            let pixels = std::slice::from_raw_parts_mut(bits.cast::<[u8; 4]>(), count);
            decorate(pixels, side as usize, result, docked);
            UpdateLayeredWindow(
                hwnd,
                null_mut(),
                &dst,
                &size,
                dc,
                &src,
                0,
                &blend,
                ULW_ALPHA,
            ) != 0
        } else {
            false
        };
        SelectObject(dc, old);
        DeleteObject(bitmap);
        DeleteDC(dc);
        shown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hovering_a_tab_stays_inside_the_expanded_hit_area() {
        for size in [52, 65, 78, 104] {
            let mut full = vec![[140, 63, 28, 255]; size * size];
            let mut tab = full.clone();
            decorate(&mut full, size, None, false);
            decorate(&mut tab, size, None, true);
            assert!(tab.iter().any(|p| p[3] == 255));
            for (a, b) in tab.iter().zip(&full) {
                assert!(a[3] == 0 || b[3] != 0);
            }
        }
    }
}
