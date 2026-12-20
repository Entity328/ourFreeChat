<?php

declare(strict_types=1);

/**
 * 图片格式识别、尺寸/像素校验、Base64 校验、尾随载荷裁剪与隐私元数据清理。
 * 与原 lib/image.js 等价。
 *
 * 只支持 PNG / JPEG / GIF / WebP，拒绝 SVG。
 * 按文件头重新识别格式，裁掉尾随数据，并自动清除 EXIF / XMP / IPTC / 注释等
 * 隐私元数据块（只重排容器结构，不解码/重编码像素，因此画质几乎不受影响）。
 */

const IMAGE_MAX_BYTES = 4 * 1024 * 1024;
const IMAGE_MAX_DIMENSION = 8192;
const IMAGE_MAX_PIXELS = 25000000;

// 4 * ceil(4MB / 3) + 64 —— 与 data URL 上限一致。
const MAX_IMAGE_DATA_URL_LENGTH = 5592405 + 64;

const IMAGE_EXTENSIONS = [
    'image/png' => 'png',
    'image/jpeg' => 'jpg',
    'image/gif' => 'gif',
    'image/webp' => 'webp',
];

const PNG_SIGNATURE = "\x89\x50\x4e\x47\x0d\x0a\x1a\x0a";

/** PNG 保留块：显示必要块 + 色彩/透明/物理尺寸 + APNG 动画块。 */
const PNG_KEEP_CHUNKS = [
    'IHDR' => true, 'PLTE' => true, 'IDAT' => true, 'IEND' => true,
    'tRNS' => true, 'gAMA' => true, 'cHRM' => true, 'sRGB' => true,
    'iCCP' => true, 'sBIT' => true, 'bKGD' => true, 'pHYs' => true,
    'hIST' => true, 'sPLT' => true, 'acTL' => true, 'fcTL' => true,
    'fdAT' => true,
];

/** GIF 可丢弃的扩展块标签：注释(0xfe)与纯文本(0x01)。 */
const GIF_DROP_EXTENSIONS = [0xfe => true, 0x01 => true];
/** GIF 应用扩展标识符：只保留循环控制。 */
const GIF_KEEP_APPLICATION_IDS = ['NETSCAPE2.0' => true, 'ANIMEXTS1.0' => true];

/** JPEG 帧开始标记（SOF0-15 等）。 */
const JPEG_START_OF_FRAME = [
    0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf,
];

function imageInvalid(string $message = '图片内容无效、已损坏或格式不受支持'): array
{
    return ['ok' => false, 'error' => $message];
}

function imageTooLarge(): array
{
    return imageInvalid('图片大小不能超过 4 MB');
}

function hasRange(int $offset, int $length, int $bufLen): bool
{
    return $offset >= 0 && $length >= 0 && $offset + $length <= $bufLen;
}

function dimensionsAreSafe(int $width, int $height): bool
{
    return $width > 0 && $height > 0
        && $width <= IMAGE_MAX_DIMENSION
        && $height <= IMAGE_MAX_DIMENSION
        && $width * $height <= IMAGE_MAX_PIXELS;
}

/**
 * PNG：检查签名和块结构，只保留到 IEND 为止，去掉尾随内容。
 * @return array{data:string,mimeType:string,width:int,height:int}|null
 */
function parsePng(string $buf): ?array
{
    $len = strlen($buf);
    if ($len < 33 || substr($buf, 0, 8) !== PNG_SIGNATURE) {
        return null;
    }

    $ihdrLength = unpack('N', substr($buf, 8, 4))[1];
    $ihdrType = substr($buf, 12, 4);
    if ($ihdrLength !== 13 || $ihdrType !== 'IHDR') {
        return null;
    }

    $width = unpack('N', substr($buf, 16, 4))[1];
    $height = unpack('N', substr($buf, 20, 4))[1];

    $offset = 8;
    $seenData = false;
    $endOffset = -1;

    while ($offset + 12 <= $len) {
        $chunkLength = unpack('N', substr($buf, $offset, 4))[1];
        $type = substr($buf, $offset + 4, 4);
        $chunkEnd = $offset + 12 + $chunkLength;
        if ($chunkEnd > $len) {
            return null;
        }
        if ($type === 'IDAT') {
            $seenData = true;
        }
        if ($type === 'IEND') {
            $endOffset = $chunkEnd;
            break;
        }
        $offset = $chunkEnd;
    }

    if (!$seenData || $endOffset < 0) {
        return null;
    }

    return ['data' => substr($buf, 0, $endOffset), 'mimeType' => 'image/png', 'width' => $width, 'height' => $height];
}

function findFirstJpegEnd(string $buf, int $start): int
{
    $len = strlen($buf);
    for ($i = $start; $i < $len - 1; $i++) {
        if (ord($buf[$i]) === 0xff && ord($buf[$i + 1]) === 0xd9) {
            return $i + 2;
        }
    }
    return -1;
}

/**
 * JPEG：解析文件头与帧头取得尺寸，在 EOI 处截断尾随内容。不解码像素。
 */
function parseJpeg(string $buf): ?array
{
    $len = strlen($buf);
    if ($len < 4 || ord($buf[0]) !== 0xff || ord($buf[1]) !== 0xd8) {
        return null;
    }

    $offset = 2;
    $width = 0;
    $height = 0;

    while ($offset + 1 < $len) {
        if (ord($buf[$offset]) !== 0xff) {
            return null;
        }
        while ($offset < $len && ord($buf[$offset]) === 0xff) {
            $offset++;
        }
        if ($offset >= $len) {
            break;
        }

        $marker = ord($buf[$offset]);
        $offset++;

        if ($marker === 0xd9 || $marker === 0x00) {
            return null;
        }
        if ($marker === 0x01 || $marker === 0xd8) {
            continue;
        }
        if ($marker >= 0xd0 && $marker <= 0xd7) {
            continue;
        }

        if (!hasRange($offset, 2, $len)) {
            return null;
        }
        $segLen = unpack('n', substr($buf, $offset, 2))[1];
        if ($segLen < 2 || !hasRange($offset, $segLen, $len)) {
            return null;
        }

        if (in_array($marker, JPEG_START_OF_FRAME, true)) {
            if ($segLen < 7) {
                return null;
            }
            $height = unpack('n', substr($buf, $offset + 3, 2))[1];
            $width = unpack('n', substr($buf, $offset + 5, 2))[1];
        }

        if ($marker === 0xda) {
            if ($width === 0 || $height === 0) {
                return null;
            }
            $scanStart = $offset + $segLen;
            $endOffset = findFirstJpegEnd($buf, $scanStart);
            if ($endOffset < 0) {
                return null;
            }
            return ['data' => substr($buf, 0, $endOffset), 'mimeType' => 'image/jpeg', 'width' => $width, 'height' => $height];
        }

        $offset += $segLen;
    }

    return null;
}

function skipGifSubBlocks(string $buf, int $start): int
{
    $len = strlen($buf);
    $offset = $start;
    while ($offset < $len) {
        $size = ord($buf[$offset]);
        $offset++;
        if ($size === 0) {
            return $offset;
        }
        $offset += $size;
        if ($offset > $len) {
            return -1;
        }
    }
    return -1;
}

/**
 * GIF：走一遍块结构确认图片帧与结尾标记，尾随数据被裁掉。
 */
function parseGif(string $buf): ?array
{
    $len = strlen($buf);
    if ($len < 14) {
        return null;
    }

    $header = substr($buf, 0, 6);
    if ($header !== 'GIF87a' && $header !== 'GIF89a') {
        return null;
    }

    $width = unpack('v', substr($buf, 6, 2))[1];
    $height = unpack('v', substr($buf, 8, 2))[1];
    $packed = ord($buf[10]);

    $offset = 13;
    if ($packed & 0x80) {
        $offset += 3 * (1 << (($packed & 0x07) + 1));
    }
    if ($offset > $len) {
        return null;
    }

    $frames = 0;
    while ($offset < $len) {
        $introducer = ord($buf[$offset]);
        $offset++;

        if ($introducer === 0x3b) {
            if ($frames === 0) {
                return null;
            }
            return ['data' => substr($buf, 0, $offset), 'mimeType' => 'image/gif', 'width' => $width, 'height' => $height];
        }

        if ($introducer === 0x21) {
            if ($offset >= $len) {
                return null;
            }
            $offset++;
            $offset = skipGifSubBlocks($buf, $offset);
            if ($offset < 0) {
                return null;
            }
            continue;
        }

        if ($introducer === 0x2c) {
            if (!hasRange($offset, 9, $len)) {
                return null;
            }
            $imagePacked = ord($buf[$offset + 8]);
            $offset += 9;
            if ($imagePacked & 0x80) {
                $offset += 3 * (1 << (($imagePacked & 0x07) + 1));
            }
            if ($offset >= $len) {
                return null;
            }
            $offset++;
            $offset = skipGifSubBlocks($buf, $offset);
            if ($offset < 0) {
                return null;
            }
            $frames++;
            continue;
        }

        return null;
    }

    return null;
}

/**
 * WebP：校验 RIFF 长度与 VP8/VP8L/VP8X 头部，去掉 RIFF 声明之外的数据。
 */
function parseWebp(string $buf): ?array
{
    $len = strlen($buf);
    if ($len < 20 || substr($buf, 0, 4) !== 'RIFF' || substr($buf, 8, 4) !== 'WEBP') {
        return null;
    }

    $riffSize = unpack('V', substr($buf, 4, 4))[1];
    $totalSize = $riffSize + 8;
    if ($riffSize < 12 || $totalSize > $len) {
        return null;
    }

    $data = substr($buf, 0, $totalSize);
    $offset = 12;
    $width = 0;
    $height = 0;

    while ($offset + 8 <= $totalSize) {
        $chunkType = substr($data, $offset, 4);
        $chunkSize = unpack('V', substr($data, $offset + 4, 4))[1];
        $chunkDataStart = $offset + 8;
        $chunkDataEnd = $chunkDataStart + $chunkSize;
        if ($chunkDataEnd > $totalSize) {
            return null;
        }

        if ($chunkType === 'VP8X') {
            if ($chunkSize < 10) {
                return null;
            }
            $width = 1 + unpackLE24($data, $chunkDataStart + 4);
            $height = 1 + unpackLE24($data, $chunkDataStart + 7);
        } elseif ($chunkType === 'VP8 ') {
            if (
                $chunkSize < 10
                || ord($data[$chunkDataStart + 3]) !== 0x9d
                || ord($data[$chunkDataStart + 4]) !== 0x01
                || ord($data[$chunkDataStart + 5]) !== 0x2a
            ) {
                return null;
            }
            $width = unpack('v', substr($data, $chunkDataStart + 6, 2))[1] & 0x3fff;
            $height = unpack('v', substr($data, $chunkDataStart + 8, 2))[1] & 0x3fff;
        } elseif ($chunkType === 'VP8L') {
            if ($chunkSize < 5 || ord($data[$chunkDataStart]) !== 0x2f) {
                return null;
            }
            $bits = unpack('V', substr($data, $chunkDataStart + 1, 4))[1];
            $width = ($bits & 0x3fff) + 1;
            $height = (($bits >> 14) & 0x3fff) + 1;
        }

        if ($width > 0 && $height > 0) {
            break;
        }

        $offset = $chunkDataEnd + ($chunkSize & 1);
    }

    if ($width === 0 || $height === 0) {
        return null;
    }

    return ['data' => $data, 'mimeType' => 'image/webp', 'width' => $width, 'height' => $height];
}

/** 读取 24 位小端无符号整数。 */
function unpackLE24(string $buf, int $offset): int
{
    return ord($buf[$offset]) | (ord($buf[$offset + 1]) << 8) | (ord($buf[$offset + 2]) << 16);
}

function detectImage(string $buf): ?array
{
    foreach ([parsePng(...), parseJpeg(...), parseGif(...), parseWebp(...)] as $parser) {
        $result = $parser($buf);
        if ($result) {
            return $result;
        }
    }
    return null;
}

/**
 * 重新拼装 PNG：丢弃 eXIf / 文本 / 时间等元数据块。
 * 遇到无法识别的关键块（首字母大写）时整体失败。
 */
function stripPngMetadata(string $buf): ?array
{
    $len = strlen($buf);
    $parts = [PNG_SIGNATURE];
    $offset = 8;
    $removed = false;
    $seenEnd = false;

    while ($offset + 12 <= $len) {
        $chunkLength = unpack('N', substr($buf, $offset, 4))[1];
        $type = substr($buf, $offset + 4, 4);
        $chunkEnd = $offset + 12 + $chunkLength;
        if ($chunkEnd > $len) {
            return null;
        }

        if (isset(PNG_KEEP_CHUNKS[$type])) {
            $parts[] = substr($buf, $offset, $chunkEnd - $offset);
        } elseif ((ord($type[0]) & 0x20) === 0) {
            return null;
        } else {
            $removed = true;
        }

        $offset = $chunkEnd;
        if ($type === 'IEND') {
            $seenEnd = true;
            break;
        }
    }

    if (!$seenEnd) {
        return null;
    }
    return ['data' => implode('', $parts), 'removed' => $removed];
}

/**
 * 判断 JPEG 段是否保留。
 * APP1(EXIF/XMP)、APP13(IPTC)、COM(注释)丢弃；APP0(JFIF)、APP2(仅ICC)、APP14(Adobe)保留。
 */
function shouldKeepJpegSegment(int $marker, string $buf, int $offset, int $length): bool
{
    if ($marker === 0xe0 || $marker === 0xee) {
        return true;
    }
    if ($marker === 0xe2) {
        $identifier = substr($buf, $offset + 2, min(12, $length - 2));
        return $identifier === "ICC_PROFILE\x00";
    }
    if ($marker >= 0xe1 && $marker <= 0xef) {
        return false;
    }
    if ($marker === 0xfe) {
        return false;
    }
    return true;
}

/**
 * 找到扫描数据之后的标记位置。
 */
function findJpegScanEnd(string $buf, int $start): int
{
    $len = strlen($buf);
    $index = $start;
    while ($index + 1 < $len) {
        if (ord($buf[$index]) !== 0xff) {
            $index++;
            continue;
        }
        $next = ord($buf[$index + 1]);
        if ($next === 0x00 || ($next >= 0xd0 && $next <= 0xd7) || $next === 0xff) {
            $index++;
            continue;
        }
        return $index;
    }
    return -1;
}

/**
 * 重新拼装 JPEG：逐段复制，丢掉 APP1/APP13/COM 等元数据段。
 */
function stripJpegMetadata(string $buf): ?array
{
    $len = strlen($buf);
    if ($len < 4 || ord($buf[0]) !== 0xff || ord($buf[1]) !== 0xd8) {
        return null;
    }

    $parts = ["\xff\xd8"];
    $offset = 2;
    $removed = false;
    $sawScan = false;

    while ($offset + 1 < $len) {
        if (ord($buf[$offset]) !== 0xff) {
            return null;
        }

        $markerStart = $offset;
        while ($offset < $len && ord($buf[$offset]) === 0xff) {
            $offset++;
        }
        if ($offset >= $len) {
            return null;
        }

        $marker = ord($buf[$offset]);
        $offset++;

        if ($marker === 0xd9) {
            if (!$sawScan) {
                return null;
            }
            $parts[] = "\xff\xd9";
            return ['data' => implode('', $parts), 'removed' => $removed];
        }
        if ($marker === 0xd8 || $marker === 0x00) {
            return null;
        }
        if ($marker === 0x01 || ($marker >= 0xd0 && $marker <= 0xd7)) {
            $parts[] = substr($buf, $markerStart, $offset - $markerStart);
            continue;
        }

        if (!hasRange($offset, 2, $len)) {
            return null;
        }
        $segLen = unpack('n', substr($buf, $offset, 2))[1];
        $segmentEnd = $offset + $segLen;
        if ($segLen < 2 || $segmentEnd > $len) {
            return null;
        }

        if (shouldKeepJpegSegment($marker, $buf, $offset, $segLen)) {
            $parts[] = substr($buf, $markerStart, $segmentEnd - $markerStart);
        } else {
            $removed = true;
        }
        $offset = $segmentEnd;

        if ($marker === 0xda) {
            $sawScan = true;
            $scanEnd = findJpegScanEnd($buf, $offset);
            if ($scanEnd < 0) {
                return null;
            }
            $parts[] = substr($buf, $offset, $scanEnd - $offset);
            $offset = $scanEnd;
        }
    }

    return null;
}

/**
 * 重新拼装 GIF：丢弃注释、纯文本与 XMP 等应用扩展，保留循环控制与图像帧。
 */
function stripGifMetadata(string $buf): ?array
{
    $len = strlen($buf);
    if ($len < 14) {
        return null;
    }
    $header = substr($buf, 0, 6);
    if ($header !== 'GIF87a' && $header !== 'GIF89a') {
        return null;
    }

    $packed = ord($buf[10]);
    $offset = 13;
    if ($packed & 0x80) {
        $offset += 3 * (1 << (($packed & 0x07) + 1));
    }
    if ($offset > $len) {
        return null;
    }

    $parts = [substr($buf, 0, $offset)];
    $removed = false;
    $frames = 0;

    while ($offset < $len) {
        $introducer = ord($buf[$offset]);

        if ($introducer === 0x3b) {
            if ($frames === 0) {
                return null;
            }
            $parts[] = substr($buf, $offset, 1);
            return ['data' => implode('', $parts), 'removed' => $removed];
        }

        if ($introducer === 0x21) {
            $blockStart = $offset;
            if ($offset + 2 > $len) {
                return null;
            }
            $label = ord($buf[$offset + 1]);
            $subBlockEnd = skipGifSubBlocks($buf, $offset + 2);
            if ($subBlockEnd < 0) {
                return null;
            }

            if (shouldKeepGifExtension($label, $buf, $blockStart, $subBlockEnd)) {
                $parts[] = substr($buf, $blockStart, $subBlockEnd - $blockStart);
            } else {
                $removed = true;
            }
            $offset = $subBlockEnd;
            continue;
        }

        if ($introducer === 0x2c) {
            $blockStart = $offset;
            if (!hasRange($offset + 1, 9, $len)) {
                return null;
            }
            $imagePacked = ord($buf[$offset + 1 + 8]);
            $offset += 1 + 9;
            if ($imagePacked & 0x80) {
                $offset += 3 * (1 << (($imagePacked & 0x07) + 1));
            }
            if ($offset >= $len) {
                return null;
            }
            $offset++;
            $offset = skipGifSubBlocks($buf, $offset);
            if ($offset < 0) {
                return null;
            }
            $parts[] = substr($buf, $blockStart, $offset - $blockStart);
            $frames++;
            continue;
        }

        return null;
    }

    return null;
}

function shouldKeepGifExtension(int $label, string $buf, int $blockStart, int $blockEnd): bool
{
    if (isset(GIF_DROP_EXTENSIONS[$label])) {
        return false;
    }

    if ($label === 0xff) {
        $identifierStart = $blockStart + 3;
        if ($blockEnd - $identifierStart < 11) {
            return false;
        }
        $identifier = substr($buf, $identifierStart, 11);
        return isset(GIF_KEEP_APPLICATION_IDS[$identifier]);
    }

    return true;
}

/**
 * 重新拼装 WebP：删除 EXIF / XMP 块，清掉 VP8X 中对应标志位。
 */
function stripWebpMetadata(string $buf): ?array
{
    $len = strlen($buf);
    if (
        $len < 20
        || substr($buf, 0, 4) !== 'RIFF'
        || substr($buf, 8, 4) !== 'WEBP'
    ) {
        return null;
    }

    $riffSize = unpack('V', substr($buf, 4, 4))[1];
    if ($riffSize < 12 || $riffSize + 8 > $len) {
        return null;
    }

    $end = $riffSize + 8;
    $chunks = [];
    $offset = 12;
    $removed = false;

    while ($offset + 8 <= $end) {
        $chunkType = substr($buf, $offset, 4);
        $chunkSize = unpack('V', substr($buf, $offset + 4, 4))[1];
        $dataStart = $offset + 8;
        $dataEnd = $dataStart + $chunkSize;
        $paddedEnd = $dataEnd + ($chunkSize & 1);
        if ($paddedEnd > $end) {
            return null;
        }

        if ($chunkType === 'EXIF' || $chunkType === 'XMP ') {
            $removed = true;
        } elseif ($chunkType === 'VP8X') {
            if ($chunkSize < 10) {
                return null;
            }
            $data = substr($buf, $dataStart, $chunkSize);
            $data[0] = chr(ord($data[0]) & ~0x0c); // 清除 EXIF(0x08) 与 XMP(0x04) 标志
            $chunks[] = ['type' => $chunkType, 'data' => $data];
        } else {
            $chunks[] = ['type' => $chunkType, 'data' => substr($buf, $dataStart, $chunkSize)];
        }

        $offset = $paddedEnd;
    }

    if ($offset !== $end) {
        return null;
    }

    $parts = [];
    $total = 4; // "WEBP"
    foreach ($chunks as $chunk) {
        $padding = strlen($chunk['data']) & 1;
        $header = $chunk['type'] . pack('V', strlen($chunk['data']));
        $parts[] = $header;
        $parts[] = $chunk['data'];
        if ($padding) {
            $parts[] = "\x00";
        }
        $total += 8 + strlen($chunk['data']) + $padding;
    }

    $header = "RIFF" . pack('V', $total) . "WEBP";
    return ['data' => $header . implode('', $parts), 'removed' => $removed];
}

const METADATA_STRIPPERS = [
    'image/png' => 'stripPngMetadata',
    'image/jpeg' => 'stripJpegMetadata',
    'image/gif' => 'stripGifMetadata',
    'image/webp' => 'stripWebpMetadata',
];

/** 清除图片中的隐私元数据（EXIF、XMP、IPTC、注释等）。 */
function stripImageMetadata(array $image): ?array
{
    $strip = METADATA_STRIPPERS[$image['mimeType']] ?? null;
    if (!$strip) {
        return null;
    }
    return $strip($image['data']);
}

/**
 * 接受 data URL，不信任声明的 MIME：
 * 按文件头重新识别格式、校验尺寸/像素上限、裁掉尾随数据、清除隐私元数据。
 */
function parseImageDataUrl(mixed $value): array
{
    if (!is_string($value) || $value === '') {
        return imageInvalid('图片数据格式不正确');
    }
    if (strlen($value) > MAX_IMAGE_DATA_URL_LENGTH) {
        return imageTooLarge();
    }

    if (!preg_match('/^data:(image\/(?:png|jpeg|gif|webp));base64,([A-Za-z0-9+\/]+={0,2})$/', $value, $m)) {
        return imageInvalid('图片格式仅支持 PNG、JPEG、GIF、WebP');
    }

    $declaredMime = $m[1];
    $base64 = $m[2];
    if (strlen($base64) % 4 !== 0) {
        return imageInvalid('图片数据不是有效的 Base64');
    }

    $buf = base64_decode($base64, true);
    if ($buf === false) {
        return imageInvalid('图片数据不是有效的 Base64');
    }
    if ($buf === '') {
        return imageInvalid('图片内容为空');
    }
    if (strlen($buf) > IMAGE_MAX_BYTES) {
        return imageTooLarge();
    }

    $detected = detectImage($buf);
    if (!$detected) {
        return imageInvalid();
    }
    if ($detected['mimeType'] !== $declaredMime) {
        return imageInvalid('图片内容与声明的格式不一致');
    }
    if (!dimensionsAreSafe($detected['width'], $detected['height'])) {
        return imageInvalid('图片尺寸不能超过 8192×8192 或 2500 万像素');
    }

    // 清除元数据后重新解析一遍，确认容器结构仍有效、尺寸未变。失败即拒绝。
    $stripped = stripImageMetadata($detected);
    if (!$stripped) {
        return imageInvalid('图片元数据清理失败，请换一张图片重试');
    }

    $verified = detectImage($stripped['data']);
    if (
        !$verified
        || $verified['mimeType'] !== $detected['mimeType']
        || $verified['width'] !== $detected['width']
        || $verified['height'] !== $detected['height']
    ) {
        return imageInvalid('图片元数据清理失败，请换一张图片重试');
    }

    $extension = IMAGE_EXTENSIONS[$verified['mimeType']] ?? null;
    if (!$extension) {
        return imageInvalid();
    }

    return [
        'ok' => true,
        'image' => [
            'mimeType' => $verified['mimeType'],
            'extension' => $extension,
            'width' => $verified['width'],
            'height' => $verified['height'],
            'byteSize' => strlen($stripped['data']),
            'data' => $stripped['data'],
            'metadataRemoved' => $stripped['removed'],
        ],
    ];
}

function imageExtension(?string $mimeType): ?string
{
    return $mimeType !== null ? (IMAGE_EXTENSIONS[$mimeType] ?? null) : null;
}
