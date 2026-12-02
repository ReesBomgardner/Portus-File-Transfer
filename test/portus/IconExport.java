package portus;

import portus.workbench.ui.WorkbenchTheme;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * The application icon for the packages, from the icon the workbench draws for itself
 * ({@link WorkbenchTheme#createAppIconImage}, and its small drawing for 16 and 32 pixels), so
 * the two never differ. Writes
 * {@code icon-<size>.png} for each size macOS's iconset needs, and {@code app.ico} for Windows
 * (PNG images inside an ICO, which Windows has read since Vista).
 *
 * <p>Run by the packaging scripts: {@code IconExport <folder>}.
 */
public final class IconExport {
    private static final int[] SIZES = {16, 32, 48, 64, 128, 256, 512, 1024};

    public static void main(String[] args) throws IOException {
        if (args.length != 1) {
            System.out.println("usage: IconExport <folder>");
            System.exit(2);
        }
        System.setProperty("java.awt.headless", "true");
        Path out = Files.createDirectories(Path.of(args[0]));
        BufferedImage master = WorkbenchTheme.createAppIconImage(), small = WorkbenchTheme.createSmallAppIconImage();
        List<byte[]> forIco = new ArrayList<>();
        for (int size : SIZES) {
            byte[] png = png(WorkbenchTheme.scaledIcon(size <= 32 ? small : master, size));
            Files.write(out.resolve("icon-" + size + ".png"), png);
            if (size <= 256) forIco.add(png);
        }
        Files.write(out.resolve("app.ico"), ico(forIco, new int[]{16, 32, 48, 64, 128, 256}));
        System.out.println("icons written to " + out);
    }

    private static byte[] png(BufferedImage image) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        ImageIO.write(image, "png", bytes);
        return bytes.toByteArray();
    }

    /** An ICO file: a 6-byte header, a 16-byte entry per image, then the images. */
    static byte[] ico(List<byte[]> pngs, int[] sizes) {
        int headerSize = 6 + 16 * pngs.size();
        int total = headerSize + pngs.stream().mapToInt(p -> p.length).sum();
        ByteBuffer out = ByteBuffer.allocate(total).order(ByteOrder.LITTLE_ENDIAN);
        out.putShort((short) 0).putShort((short) 1).putShort((short) pngs.size());
        int offset = headerSize;
        for (int i = 0; i < pngs.size(); i++) {
            int size = sizes[i];
            out.put((byte) (size >= 256 ? 0 : size)).put((byte) (size >= 256 ? 0 : size)); // 0 means 256
            out.put((byte) 0).put((byte) 0);                       // no palette, reserved
            out.putShort((short) 1).putShort((short) 32);          // planes, bits per pixel
            out.putInt(pngs.get(i).length).putInt(offset);
            offset += pngs.get(i).length;
        }
        for (byte[] png : pngs) out.put(png);
        return out.array();
    }
}
