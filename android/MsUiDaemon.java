import android.app.UiAutomation;
import android.graphics.Rect;
import android.view.accessibility.AccessibilityNodeInfo;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;

public class MsUiDaemon {
    private static final int MAX_DEPTH = 64;
    private static final int MAX_NODES = 2500;
    private static final int MAX_ROOT_RETRIES = 5;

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
        sb.append("<node text=\""); esc(sb, node.getText());
        sb.append("\" resource-id=\""); esc(sb, node.getViewIdResourceName());
        sb.append("\" class=\""); esc(sb, node.getClassName());
        sb.append("\" package=\""); esc(sb, node.getPackageName());
        sb.append("\" content-desc=\""); esc(sb, node.getContentDescription());
        sb.append("\" clickable=\"").append(node.isClickable());
        sb.append("\" editable=\"").append(node.isEditable());
        sb.append("\" enabled=\"").append(node.isEnabled());
        sb.append("\" scrollable=\"").append(node.isScrollable());
        sb.append("\" password=\"").append(node.isPassword());
        sb.append("\" bounds=\"[").append(rect.left).append(',').append(rect.top)
          .append("][").append(rect.right).append(',').append(rect.bottom).append("]\">");
        int count = node.getChildCount();
        for (int i = 0; i < count; i++) {
            AccessibilityNodeInfo child = node.getChild(i);
            if (child == null) {
                truncated[0] = true;
                continue;
            }
            if (child.isVisibleToUser()) {
                if (counter[0] >= MAX_NODES || depth + 1 > MAX_DEPTH) {
                    truncated[0] = true;
                    break;
                }
                dumpNode(child, sb, rect, depth + 1, counter, truncated);
            }
        }
        sb.append("</node>");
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
                AccessibilityNodeInfo root = null;
                for (int tries = 0; tries < MAX_ROOT_RETRIES; tries++) {
                    root = ui.getRootInActiveWindow();
                    if (root != null) break;
                    Thread.sleep(30);
                }
                if (root == null) {
                    out.write("ERR null_root\n".getBytes(StandardCharsets.UTF_8));
                    out.flush();
                    continue;
                }
                StringBuilder body = new StringBuilder(8192);
                boolean[] truncated = new boolean[]{false};
                dumpNode(root, body, rect, 0, new int[]{0}, truncated);
                StringBuilder sb = new StringBuilder(body.length() + 128);
                sb.append(truncated[0]
                    ? "<?xml version='1.0' encoding='UTF-8' standalone='yes'?><hierarchy rotation=\"0\" truncated=\"true\">"
                    : "<?xml version='1.0' encoding='UTF-8' standalone='yes'?><hierarchy rotation=\"0\">");
                sb.append(body);
                sb.append("</hierarchy>");
                byte[] bytes = sb.toString().getBytes(StandardCharsets.UTF_8);
                out.write(("OK " + bytes.length + "\n").getBytes(StandardCharsets.UTF_8));
                out.write(bytes);
                out.write('\n');
                out.flush();
            }
        } finally {
            try { disconnect.invoke(wrapper); } catch (Throwable ignored) {}
            System.exit(0);
        }
    }
}
