import android.app.UiAutomation;
import android.graphics.Rect;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.accessibility.AccessibilityWindowInfo;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class MsUiDaemon {
    private static final int MAX_DEPTH = 64;
    private static final int MAX_NODES = 2500;
    private static final int MAX_ROOT_RETRIES = 5;
    private static final byte[] XML_HDR_OK = "<?xml version='1.0' encoding='UTF-8' standalone='yes'?><hierarchy rotation=\"0\">".getBytes(StandardCharsets.UTF_8);
    private static final byte[] XML_HDR_TRUNC = "<?xml version='1.0' encoding='UTF-8' standalone='yes'?><hierarchy rotation=\"0\" truncated=\"true\">".getBytes(StandardCharsets.UTF_8);
    private static final byte[] XML_FTR = "</hierarchy>".getBytes(StandardCharsets.UTF_8);

    private static void safeRecycle(AccessibilityNodeInfo node) {
        if (node == null) return;
        try { node.recycle(); } catch (Throwable ignored) {}
    }

    private static void safeRecycle(AccessibilityWindowInfo win) {
        if (win == null) return;
        try { win.recycle(); } catch (Throwable ignored) {}
    }

    private static void esc(StringBuilder sb, CharSequence cs) {
        if (cs == null) return;
        for (int i = 0, n = cs.length(); i < n; i++) {
            char c = cs.charAt(i);
            switch (c) {
                case '&': sb.append("&amp;"); break;
                case '<': sb.append("&lt;"); break;
                case '>': sb.append("&gt;"); break;
                case '"': sb.append("&quot;"); break;
                case '\'': sb.append("&apos;"); break;
                case '\n': sb.append("&#10;"); break;
                case '\r': sb.append("&#13;"); break;
                case '\t': sb.append("&#9;"); break;
                default:
                    if (c >= 0x20) sb.append(c);
            }
        }
    }

    private static void dumpNode(AccessibilityNodeInfo node, StringBuilder sb, Rect rect, int depth, int[] counter, boolean[] truncated) {
        if (node == null) return;
        if (depth > MAX_DEPTH || counter[0] >= MAX_NODES) {
            truncated[0] = true;
            return;
        }
        counter[0]++;
        node.getBoundsInScreen(rect);
        boolean isPassword = node.isPassword();
        sb.append("<node text=\"");
        if (!isPassword) esc(sb, node.getText());
        sb.append("\" resource-id=\""); esc(sb, node.getViewIdResourceName());
        sb.append("\" class=\""); esc(sb, node.getClassName());
        sb.append("\" package=\""); esc(sb, node.getPackageName());
        sb.append("\" content-desc=\"");
        if (!isPassword) esc(sb, node.getContentDescription());
        sb.append("\" checkable=\"").append(node.isCheckable());
        sb.append("\" checked=\"").append(node.isChecked());
        sb.append("\" clickable=\"").append(node.isClickable());
        sb.append("\" editable=\"").append(node.isEditable());
        sb.append("\" enabled=\"").append(node.isEnabled());
        sb.append("\" focused=\"").append(node.isFocused());
        sb.append("\" scrollable=\"").append(node.isScrollable());
        sb.append("\" long-clickable=\"").append(node.isLongClickable());
        sb.append("\" password=\"").append(isPassword);
        sb.append("\" selected=\"").append(node.isSelected());
        sb.append("\" bounds=\"[").append(rect.left).append(',').append(rect.top)
          .append("][").append(rect.right).append(',').append(rect.bottom).append("]\">");
        int count = node.getChildCount();
        for (int i = 0; i < count; i++) {
            AccessibilityNodeInfo child = node.getChild(i);
            if (child == null) {
                truncated[0] = true;
                continue;
            }
            try {
                if (child.isVisibleToUser()) {
                    if (counter[0] >= MAX_NODES || depth + 1 > MAX_DEPTH) {
                        truncated[0] = true;
                        break;
                    }
                    dumpNode(child, sb, rect, depth + 1, counter, truncated);
                }
            } finally {
                safeRecycle(child);
            }
        }
        sb.append("</node>");
    }

    private static List<AccessibilityNodeInfo> collectRoots(UiAutomation ui) {
        List<AccessibilityNodeInfo> roots = new ArrayList<AccessibilityNodeInfo>();
        Set<Integer> seenWindowIds = new HashSet<Integer>();
        AccessibilityNodeInfo active = null;
        try { active = ui.getRootInActiveWindow(); } catch (Throwable ignored) {}
        if (active != null) {
            roots.add(active);
            seenWindowIds.add(active.getWindowId());
        }
        List<AccessibilityWindowInfo> windows = null;
        try { windows = ui.getWindows(); } catch (Throwable ignored) {}
        if (windows != null && !windows.isEmpty()) {
            try {
                List<AccessibilityWindowInfo> appWindows = new ArrayList<AccessibilityWindowInfo>();
                for (int i = 0; i < windows.size(); i++) {
                    AccessibilityWindowInfo w = windows.get(i);
                    if (w == null) continue;
                    if (w.getType() != AccessibilityWindowInfo.TYPE_APPLICATION) continue;
                    appWindows.add(w);
                }
                Collections.sort(appWindows, new Comparator<AccessibilityWindowInfo>() {
                    @Override
                    public int compare(AccessibilityWindowInfo a, AccessibilityWindowInfo b) {
                        if (a.isActive() != b.isActive()) return a.isActive() ? -1 : 1;
                        return Integer.compare(b.getLayer(), a.getLayer());
                    }
                });
                for (int i = 0; i < appWindows.size(); i++) {
                    AccessibilityWindowInfo w = appWindows.get(i);
                    if (seenWindowIds.contains(w.getId())) continue;
                    AccessibilityNodeInfo r = null;
                    try { r = w.getRoot(); } catch (Throwable ignored) {}
                    if (r != null && r.isVisibleToUser() && !roots.contains(r)) {
                        roots.add(r);
                        seenWindowIds.add(w.getId());
                    } else {
                        safeRecycle(r);
                    }
                }
            } finally {
                for (int i = 0; i < windows.size(); i++) {
                    safeRecycle(windows.get(i));
                }
            }
        }
        return roots;
    }

    public static void main(String[] args) throws Exception {
        Class<?> wrapCls = Class.forName("com.android.uiautomator.core.UiAutomationShellWrapper");
        Object wrapper = wrapCls.getDeclaredConstructor().newInstance();
        Method connect = wrapCls.getMethod("connect");
        Method disconnect = wrapCls.getMethod("disconnect");
        Method setCompressed = wrapCls.getMethod("setCompressedLayoutHierarchy", boolean.class);
        Method getUi = wrapCls.getMethod("getUiAutomation");
        connect.invoke(wrapper);
        try {
            setCompressed.invoke(wrapper, true);
            UiAutomation ui = (UiAutomation) getUi.invoke(wrapper);
            Method clearCache = null;
            try { clearCache = UiAutomation.class.getMethod("clearCache"); } catch (Throwable ignored) {}
            OutputStream out = System.out;
            out.write("READY\n".getBytes(StandardCharsets.UTF_8));
            out.flush();
            BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
            Rect rect = new Rect();
            String line;
            while ((line = in.readLine()) != null) {
                line = line.trim();
                if ("QUIT".equals(line)) break;
                if (!"DUMP".equals(line)) {
                    out.write("ERR unknown_cmd\n".getBytes(StandardCharsets.UTF_8));
                    out.flush();
                    continue;
                }
                if (clearCache != null) {
                    try { clearCache.invoke(ui); } catch (Throwable ignored) {}
                }
                List<AccessibilityNodeInfo> roots = null;
                for (int tries = 0; tries < MAX_ROOT_RETRIES; tries++) {
                    roots = collectRoots(ui);
                    if (!roots.isEmpty()) break;
                    Thread.sleep(30);
                }
                if (roots == null || roots.isEmpty()) {
                    out.write("ERR null_root\n".getBytes(StandardCharsets.UTF_8));
                    out.flush();
                    continue;
                }
                StringBuilder body = new StringBuilder(8192);
                int[] counter = new int[]{0};
                boolean[] truncated = new boolean[]{false};
                try {
                    for (int i = 0; i < roots.size(); i++) {
                        if (counter[0] >= MAX_NODES) {
                            truncated[0] = true;
                            break;
                        }
                        dumpNode(roots.get(i), body, rect, 0, counter, truncated);
                    }
                } finally {
                    for (int i = 0; i < roots.size(); i++) {
                        safeRecycle(roots.get(i));
                    }
                }
                byte[] hdrBytes = truncated[0] ? XML_HDR_TRUNC : XML_HDR_OK;
                byte[] bodyBytes = body.toString().getBytes(StandardCharsets.UTF_8);
                int totalLen = hdrBytes.length + bodyBytes.length + XML_FTR.length;
                out.write(("OK " + totalLen + "\n").getBytes(StandardCharsets.UTF_8));
                out.write(hdrBytes);
                out.write(bodyBytes);
                out.write(XML_FTR);
                out.write('\n');
                out.flush();
            }
        } finally {
            try { disconnect.invoke(wrapper); } catch (Throwable ignored) {}
            System.exit(0);
        }
    }
}
