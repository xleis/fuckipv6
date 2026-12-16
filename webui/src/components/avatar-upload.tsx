import { useRef, useState } from "react";
import { ImagePlus, Trash2 } from "lucide-react";
import { label } from "../contract/invariants";
import { nodeAvatarEmoji, nodeAvatarImage } from "../node-avatar";

const MAX_IMAGE_BYTES = 12 * 1024 * 1024;
const AVATAR_SIZE = 256;

async function imageFileToAvatar(file: File): Promise<string> {
  const url = URL.createObjectURL(file);
  try {
    const image = new Image();
    image.src = url;
    await image.decode();
    const side = Math.min(image.naturalWidth, image.naturalHeight);
    if (side <= 0) throw new Error("empty image");
    const sourceX = (image.naturalWidth - side) / 2;
    const sourceY = (image.naturalHeight - side) / 2;
    const canvas = document.createElement("canvas");
    canvas.width = AVATAR_SIZE;
    canvas.height = AVATAR_SIZE;
    const context = canvas.getContext("2d");
    if (!context) throw new Error("canvas unavailable");
    context.fillStyle = "#ffffff";
    context.fillRect(0, 0, AVATAR_SIZE, AVATAR_SIZE);
    context.drawImage(image, sourceX, sourceY, side, side, 0, 0, AVATAR_SIZE, AVATAR_SIZE);
    return canvas.toDataURL("image/jpeg", 0.86);
  } finally {
    URL.revokeObjectURL(url);
  }
}

export function AvatarUpload({
  value,
  onChange,
  locale,
  disabled = false,
}: {
  value: string;
  onChange(value: string): void;
  locale: Locale;
  disabled?: boolean;
}) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const image = nodeAvatarImage(value);
  const emoji = nodeAvatarEmoji(value);

  async function chooseFile(file: File | undefined) {
    if (!file) return;
    if (!file.type.startsWith("image/")) {
      setError(label(locale, "avatar.invalid_file"));
      return;
    }
    if (file.size > MAX_IMAGE_BYTES) {
      setError(label(locale, "avatar.too_large"));
      return;
    }
    setBusy(true);
    setError("");
    try {
      onChange(await imageFileToAvatar(file));
    } catch {
      setError(label(locale, "avatar.failed"));
    } finally {
      setBusy(false);
      if (inputRef.current) inputRef.current.value = "";
    }
  }

  return (
    <div className="avatar-upload">
      <span className="avatar-upload-preview">
        {image ? (
          <img src={image} alt="" />
        ) : emoji ? (
          <span aria-hidden="true">{emoji}</span>
        ) : (
          <ImagePlus size={24} aria-hidden="true" />
        )}
      </span>
      <div className="avatar-upload-actions">
        <div className="avatar-upload-buttons">
          <button
            className="secondary-button"
            type="button"
            disabled={disabled || busy}
            onClick={() => inputRef.current?.click()}
          >
            <ImagePlus size={15} />
            {label(locale, image || emoji ? "avatar.replace" : "avatar.upload")}
          </button>
          {value ? (
            <button
              className="secondary-button"
              type="button"
              disabled={disabled || busy}
              onClick={() => {
                setError("");
                onChange("");
              }}
            >
              <Trash2 size={15} />
              {label(locale, "avatar.remove")}
            </button>
          ) : null}
        </div>
        <input
          ref={inputRef}
          type="file"
          accept="image/png,image/jpeg,image/webp,image/gif"
          hidden
          onChange={(event) => void chooseFile(event.currentTarget.files?.[0])}
        />
        {busy ? <span className="muted-copy">{label(locale, "avatar.processing")}</span> : null}
        {error ? (
          <p className="form-error" role="alert">
            {error}
          </p>
        ) : null}
      </div>
    </div>
  );
}
