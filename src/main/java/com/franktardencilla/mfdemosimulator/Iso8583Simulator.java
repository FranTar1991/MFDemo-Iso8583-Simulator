package com.franktardencilla.mfdemosimulator;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.BindException;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.BitSet;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

public class Iso8583Simulator {
    private static final int PORT = Integer.parseInt(System.getProperty("port", "8001"));
    private static final SecureRandom RNG = new SecureRandom();

    public static void main(String[] args) throws Exception {
        System.out.println("MFDemo ISO8583 Simulator - listening on 0.0.0.0:" + PORT);
        try (ServerSocket server = new ServerSocket(PORT)) {
            while (true) {
                Socket socket = server.accept();
                new Thread(() -> handleClient(socket), "client-" + socket.getRemoteSocketAddress()).start();
            }
        } catch (BindException e) {
            System.err.println("Cannot start simulator: port " + PORT + " is already in use.");
            System.err.println("Close the other simulator/java process or start this one with -Dport=8002.");
            throw e;
        }
    }

    private static void handleClient(Socket socket) {
        System.out.println("Client connected: " + socket.getRemoteSocketAddress());
        try (socket; InputStream in = socket.getInputStream();
             OutputStream out = socket.getOutputStream()) {
            while (true) {
                byte[] lenBytes = in.readNBytes(2);
                if (lenBytes.length < 2) return;
                int length = ((lenBytes[0] & 0xFF) << 8) | (lenBytes[1] & 0xFF);
                byte[] body = in.readNBytes(length);
                if (body.length < length) return;

                Frame frame = Frame.from(body);
                IsoMessage request = IsoMessage.unpack(frame.isoPayload);
                System.out.println("\nRX " + request.mti + " PC=" + request.get(3) + " STAN=" + request.get(11));
                System.out.println(request.dump());

                MacSupport.MacValidation macValidation = MacSupport.validateRequest(request);
                IsoMessage response = macValidation.valid()
                        ? ResponseEngine.createResponse(request)
                        : ResponseEngine.securityErrorResponse(request, macValidation.message());
                if (macValidation.valid() && request.has(64)) {
                    MacSupport.attachResponseMac(response);
                }

                out.write(frame.wrapResponse(response.pack()));
                out.flush();

                System.out.println("MAC " + macValidation.message());
                System.out.println("TX " + response.mti + " RC=" + response.get(39) + " " + response.transactionName);
                System.out.println(response.dump());
            }
        } catch (Exception e) {
            System.err.println("Client error: " + e.getMessage());
            e.printStackTrace();
        }
    }

    static class Frame {
        final byte[] tpdu;
        final byte[] isoPayload;

        Frame(byte[] tpdu, byte[] isoPayload) {
            this.tpdu = tpdu;
            this.isoPayload = isoPayload;
        }

        static Frame from(byte[] body) {
            if (body.length >= TPDU_LENGTH) {
                return new Frame(
                        Arrays.copyOfRange(body, 0, TPDU_LENGTH),
                        Arrays.copyOfRange(body, TPDU_LENGTH, body.length)
                );
            }
            return new Frame(new byte[0], body);
        }

        byte[] wrapResponse(byte[] isoPayload) throws IOException {
            ByteArrayOutputStream body = new ByteArrayOutputStream();
            body.write(tpdu);
            body.write(isoPayload);
            byte[] bodyBytes = body.toByteArray();
            return concat(
                    new byte[]{(byte) (bodyBytes.length >> 8), (byte) bodyBytes.length},
                    bodyBytes
            );
        }
    }

    static class ResponseEngine {
        static IsoMessage createResponse(IsoMessage request) {
            return switch (request.mti) {
                case "0200" -> saleResponse(request);
                case "0800" -> connectionTestResponse(request);
                default -> unsupportedResponse(request);
            };
        }

        static IsoMessage saleResponse(IsoMessage request) {
            IsoMessage response = standardResponse(request, "0210", "SALE APPROVED");
            if (DECLINE_AMOUNT_FIELD_4.equals(request.get(4))) {
                response.set(39, "05");
                response.transactionName = "SALE DECLINED - DEMO AMOUNT";
            }
            return response;
        }

        static IsoMessage connectionTestResponse(IsoMessage request) {
            return standardResponse(request, "0810", "NETWORK TEST APPROVED");
        }

        static IsoMessage unsupportedResponse(IsoMessage request) {
            IsoMessage response = standardResponse(request, nextResponseMti(request.mti), "UNSUPPORTED MESSAGE TYPE");
            response.set(39, "12");
            return response;
        }

        static IsoMessage securityErrorResponse(IsoMessage request, String reason) {
            IsoMessage response = standardResponse(request, nextResponseMti(request.mti), "SECURITY ERROR - " + reason);
            response.set(39, "96");
            return response;
        }

        private static IsoMessage standardResponse(IsoMessage request, String mti, String name) {
            IsoMessage response = new IsoMessage();
            response.mti = mti;
            response.transactionName = name;
            copy(request, response, 3, 4, 11, 24, 41, 49);
            String forcedTid = System.getProperty("tid", "");
            if (!forcedTid.isEmpty()) {
                response.set(41, padRight(forcedTid, 8));
            }
            response.set(37, rrn());
            response.set(38, auth());
            response.set(39, System.getProperty("rc", "00"));
            LocalDateTime now = LocalDateTime.now();
            response.set(12, now.format(DateTimeFormatter.ofPattern("HHmmss")));
            response.set(13, now.format(DateTimeFormatter.ofPattern("MMdd")));
            return response;
        }

        private static void copy(IsoMessage source, IsoMessage target, int... fields) {
            for (int field : fields) {
                if (source.has(field)) {
                    target.set(field, source.get(field));
                }
            }
        }

        private static String nextResponseMti(String requestMti) {
            try {
                return String.format("%04d", Integer.parseInt(requestMti) + 10);
            } catch (Exception e) {
                return "0810";
            }
        }

        private static String rrn() {
            return String.format("%08d    ", RNG.nextInt(100_000_000));
        }

        private static String auth() {
            return String.format("%06d", RNG.nextInt(1_000_000));
        }
    }

    static class MacSupport {
        private static final int MAC_FIELD = 64;
        private static final String DEMO_MAC_KEY = System.getProperty(
                "macKey",
                "070F74F70469F0D9070F74F70469F0D9"
        );
        private static final boolean REQUIRE_MAC = Boolean.parseBoolean(System.getProperty("requireMac", "false"));

        static MacValidation validateRequest(IsoMessage request) throws IOException {
            if (!request.has(MAC_FIELD)) {
                return REQUIRE_MAC
                        ? new MacValidation(false, "missing field 64")
                        : new MacValidation(true, "not present");
            }
            String receivedMac = request.get(MAC_FIELD).trim().toUpperCase(Locale.ROOT);
            String expectedMac = calculateMac(request.copyWithout(MAC_FIELD));
            if (!receivedMac.equals(expectedMac)) {
                return new MacValidation(false, "invalid field 64 expected=" + expectedMac + " received=" + receivedMac);
            }
            return new MacValidation(true, "field 64 valid");
        }

        static void attachResponseMac(IsoMessage response) throws IOException {
            response.fields.remove(MAC_FIELD);
            response.set(MAC_FIELD, calculateMac(response));
        }

        private static String calculateMac(IsoMessage message) throws IOException {
            try {
                return bytesToHex(calculateIso9797Alg3Mac(message.pack(), hexToBytes(DEMO_MAC_KEY)));
            } catch (Exception e) {
                throw new IOException("Could not calculate ISO9797 ALG3 MAC", e);
            }
        }

        private static byte[] calculateIso9797Alg3Mac(byte[] data, byte[] key) throws Exception {
            if (key.length != 16 && key.length != 24) {
                throw new IllegalArgumentException("macKey must be 16 or 24 bytes.");
            }
            byte[] k1 = Arrays.copyOfRange(key, 0, 8);
            byte[] k2 = Arrays.copyOfRange(key, 8, 16);
            byte[] padded = zeroPad(data);
            byte[] block = new byte[8];
            Cipher des = Cipher.getInstance("DES/ECB/NoPadding");
            for (int offset = 0; offset < padded.length; offset += 8) {
                xorInto(block, padded, offset);
                des.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(k1, "DES"));
                block = des.doFinal(block);
            }
            des.init(Cipher.DECRYPT_MODE, new SecretKeySpec(k2, "DES"));
            block = des.doFinal(block);
            des.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(k1, "DES"));
            return des.doFinal(block);
        }

        private static byte[] zeroPad(byte[] data) {
            int paddedLength = ((data.length + 7) / 8) * 8;
            return Arrays.copyOf(data, paddedLength == 0 ? 8 : paddedLength);
        }

        private static void xorInto(byte[] target, byte[] source, int sourceOffset) {
            for (int i = 0; i < target.length; i++) {
                target[i] = (byte) (target[i] ^ source[sourceOffset + i]);
            }
        }

        record MacValidation(boolean valid, String message) {}
    }

    static class IsoMessage {
        String mti;
        String transactionName = "";
        TreeMap<Integer, String> fields = new TreeMap<>();

        String get(int field) {
            return fields.getOrDefault(field, "");
        }

        void set(int field, String value) {
            if (value != null && !value.isEmpty()) {
                fields.put(field, value);
            }
        }

        boolean has(int field) {
            return fields.containsKey(field) && !fields.get(field).isEmpty();
        }

        IsoMessage copyWithout(int field) {
            IsoMessage copy = new IsoMessage();
            copy.mti = mti;
            copy.transactionName = transactionName;
            copy.fields.putAll(fields);
            copy.fields.remove(field);
            return copy;
        }

        static IsoMessage unpack(byte[] data) {
            if (data.length < MTI_LENGTH + BITMAP_HEX_LENGTH) {
                throw new IllegalArgumentException("ISO payload too short: " + data.length + " bytes");
            }

            String payload = new String(data, StandardCharsets.ISO_8859_1);
            IsoMessage message = new IsoMessage();
            int offset = 0;
            message.mti = payload.substring(offset, offset + MTI_LENGTH);
            offset += MTI_LENGTH;

            BitSet bitmap = readBitmap(payload.substring(offset, offset + BITMAP_HEX_LENGTH), 1);
            offset += BITMAP_HEX_LENGTH;
            for (int field = 2; field <= 64; field++) {
                if (!bitmap.get(field)) continue;

                FieldSpec spec = FieldSpec.of(field);
                int length = spec.fixedLength;
                if (spec.lengthDigits > 0) {
                    ensureAvailable(payload, offset, spec.lengthDigits, field);
                    length = Integer.parseInt(payload.substring(offset, offset + spec.lengthDigits));
                    offset += spec.lengthDigits;
                }
                ensureAvailable(payload, offset, length, field);
                message.set(field, payload.substring(offset, offset + length));
                offset += length;
            }
            return message;
        }

        byte[] pack() {
            BitSet bitmap = new BitSet(65);
            for (Integer field : fields.keySet()) {
                if (field >= 2 && field <= 64) {
                    bitmap.set(field);
                }
            }

            StringBuilder payload = new StringBuilder()
                    .append(mti)
                    .append(bitmapHex(bitmap));
            for (Map.Entry<Integer, String> field : fields.entrySet()) {
                FieldSpec spec = FieldSpec.of(field.getKey());
                String value = field.getValue();
                if (spec.lengthDigits > 0) {
                    payload.append(String.format("%0" + spec.lengthDigits + "d", value.length()));
                    payload.append(value);
                } else {
                    payload.append(padRight(value, spec.fixedLength));
                }
            }
            return payload.toString().getBytes(StandardCharsets.ISO_8859_1);
        }

        String dump() {
            StringBuilder sb = new StringBuilder();
            fields.forEach((field, value) -> {
                sb.append(String.format("  F%03d = [%s]%n", field, redactForLog(field, value)));
                if (field == 55) {
                    sb.append(EmvTlv.dump(value));
                }
            });
            return sb.toString();
        }

        private static void ensureAvailable(String payload, int offset, int length, int field) {
            if (offset + length > payload.length()) {
                throw new IllegalArgumentException("Field " + field + " length " + length + " exceeds message size");
            }
        }
    }

    record FieldSpec(int fixedLength, int lengthDigits) {
        static FieldSpec of(int field) {
            return switch (field) {
                case 2, 35 -> variable(2);
                case 48, 54, 55, 60, 61, 62, 63 -> variable(3);
                case 3 -> fixed(6);
                case 4 -> fixed(12);
                case 7 -> fixed(10);
                case 11 -> fixed(6);
                case 12 -> fixed(6);
                case 13 -> fixed(4);
                case 22 -> fixed(3);
                case 24 -> fixed(3);
                case 25 -> fixed(2);
                case 37 -> fixed(12);
                case 38 -> fixed(6);
                case 39 -> fixed(2);
                case 41 -> fixed(8);
                case 42 -> fixed(15);
                case 49 -> fixed(3);
                case 64 -> fixed(16);
                default -> variable(3);
            };
        }

        static FieldSpec fixed(int length) {
            return new FieldSpec(length, 0);
        }

        static FieldSpec variable(int lengthDigits) {
            return new FieldSpec(0, lengthDigits);
        }
    }

    static class EmvTlv {
        static String dump(String field55) {
            String hex = normalizeHex(field55);
            if (hex.isEmpty()) return "";
            StringBuilder sb = new StringBuilder("    DE55 decoded TLV:\n");
            int offset = 0;
            while (offset < hex.length()) {
                String tag = readTag(hex, offset);
                if (tag == null) {
                    sb.append(String.format("      [parse-error] invalid tag at hex offset %d%n", offset));
                    break;
                }
                offset += tag.length();
                LengthResult length = readLength(hex, offset);
                if (length == null) {
                    sb.append(String.format("      %s [parse-error] invalid length at hex offset %d%n", tag, offset));
                    break;
                }
                offset = length.nextOffset;
                int valueEnd = offset + length.byteLength * 2;
                if (valueEnd > hex.length()) {
                    sb.append(String.format("      %s len=%d [parse-error] value exceeds DE55 size%n", tag, length.byteLength));
                    break;
                }
                String value = hex.substring(offset, valueEnd);
                sb.append(String.format("      %s len=%d value=%s%s%n", tag, length.byteLength, value, emvTagName(tag)));
                offset = valueEnd;
            }
            return sb.toString();
        }

        private static String normalizeHex(String value) {
            String candidate = value == null ? "" : value.replaceAll("\\s+", "").toUpperCase(Locale.ROOT);
            if (candidate.length() % 2 == 0 && candidate.matches("[0-9A-F]*")) {
                return candidate;
            }
            return bytesToHex(value == null ? new byte[0] : value.getBytes(StandardCharsets.ISO_8859_1));
        }

        private static String readTag(String hex, int offset) {
            if (offset + 2 > hex.length()) return null;
            int firstByte = Integer.parseInt(hex.substring(offset, offset + 2), 16);
            int end = offset + 2;
            if ((firstByte & 0x1F) == 0x1F) {
                boolean more;
                do {
                    if (end + 2 > hex.length()) return null;
                    int nextByte = Integer.parseInt(hex.substring(end, end + 2), 16);
                    end += 2;
                    more = (nextByte & 0x80) == 0x80;
                } while (more);
            }
            return hex.substring(offset, end);
        }

        private static LengthResult readLength(String hex, int offset) {
            if (offset + 2 > hex.length()) return null;
            int firstLengthByte = Integer.parseInt(hex.substring(offset, offset + 2), 16);
            if ((firstLengthByte & 0x80) == 0) {
                return new LengthResult(firstLengthByte, offset + 2);
            }
            int lengthByteCount = firstLengthByte & 0x7F;
            if (lengthByteCount == 0 || lengthByteCount > 2 || offset + 2 + lengthByteCount * 2 > hex.length()) {
                return null;
            }
            int valueLength = Integer.parseInt(hex.substring(offset + 2, offset + 2 + lengthByteCount * 2), 16);
            return new LengthResult(valueLength, offset + 2 + lengthByteCount * 2);
        }

        private static String emvTagName(String tag) {
            return switch (tag) {
                case "4F" -> " (Application Identifier)";
                case "5A" -> " (Application PAN)";
                case "5F24" -> " (Application Expiration Date)";
                case "5F2A" -> " (Transaction Currency Code)";
                case "82" -> " (Application Interchange Profile)";
                case "95" -> " (Terminal Verification Results)";
                case "9A" -> " (Transaction Date)";
                case "9C" -> " (Transaction Type)";
                case "9F02" -> " (Authorized Amount)";
                case "9F03" -> " (Other Amount)";
                case "9F10" -> " (Issuer Application Data)";
                case "9F1A" -> " (Terminal Country Code)";
                case "9F26" -> " (Application Cryptogram)";
                case "9F27" -> " (Cryptogram Information Data)";
                case "9F33" -> " (Terminal Capabilities)";
                case "9F34" -> " (CVM Results)";
                case "9F35" -> " (Terminal Type)";
                case "9F36" -> " (Application Transaction Counter)";
                case "9F37" -> " (Unpredictable Number)";
                default -> "";
            };
        }

        record LengthResult(int byteLength, int nextOffset) {}
    }

    static BitSet readBitmap(String hex, int startField) {
        BitSet bits = new BitSet(65);
        for (int index = 0; index < hex.length(); index++) {
            int value = Integer.parseInt(hex.substring(index, index + 1), 16);
            for (int bit = 0; bit < 4; bit++) {
                if ((value & (1 << (3 - bit))) != 0) {
                    bits.set(startField + index * 4 + bit);
                }
            }
        }
        return bits;
    }

    static String bitmapHex(BitSet bits) {
        StringBuilder sb = new StringBuilder(BITMAP_HEX_LENGTH);
        for (int nibble = 1; nibble <= 64; nibble += 4) {
            int value = 0;
            for (int bit = 0; bit < 4; bit++) {
                if (bits.get(nibble + bit)) {
                    value |= 1 << (3 - bit);
                }
            }
            sb.append(Integer.toHexString(value).toUpperCase(Locale.ROOT));
        }
        return sb.toString();
    }

    static String redactForLog(int field, String value) {
        return switch (field) {
            case 2, 35, 52, 55, 64 -> "[redacted length=" + value.length() + "]";
            default -> value;
        };
    }

    static String bytesToHex(byte[] data) {
        StringBuilder sb = new StringBuilder(data.length * 2);
        for (byte b : data) {
            sb.append(String.format("%02X", b & 0xFF));
        }
        return sb.toString();
    }

    static byte[] hexToBytes(String hex) {
        String normalized = hex.replaceAll("\\s+", "");
        if ((normalized.length() & 1) != 0) {
            throw new IllegalArgumentException("Hex length must be even.");
        }
        byte[] out = new byte[normalized.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(normalized.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    static String padRight(String value, int length) {
        if (value.length() >= length) {
            return value.substring(0, length);
        }
        return value + " ".repeat(length - value.length());
    }

    static byte[] concat(byte[] first, byte[] second) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(first);
        out.write(second);
        return out.toByteArray();
    }

    private static final int TPDU_LENGTH = 5;
    private static final int MTI_LENGTH = 4;
    private static final int BITMAP_HEX_LENGTH = 16;
    private static final String DECLINE_AMOUNT_FIELD_4 = "000000009999";
}
