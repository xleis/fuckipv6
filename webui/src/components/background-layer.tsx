import { useBackground } from "../background";

export function BackgroundLayer() {
  const { imageUrl, settings } = useBackground();
  if (!imageUrl) return null;
  const size =
    settings.fit === "stretch" ? "100% 100%" : settings.fit;
  const position = `${settings.positionX}% ${settings.positionY}%`;
  const zoom = settings.scale * (settings.blur > 0 ? 1.06 : 1);
  return (
    <div className="app-background" aria-hidden="true">
      <div
        className="app-background-image"
        style={{
          backgroundImage: `url("${imageUrl}")`,
          backgroundSize: size,
          backgroundPosition: position,
          opacity: settings.imageOpacity,
          filter: settings.blur > 0 ? `blur(${settings.blur}px)` : undefined,
          transform: zoom !== 1 ? `scale(${zoom})` : undefined,
          transformOrigin: position,
        }}
      />
      <div className="app-background-dim" style={{ opacity: settings.dim }} />
    </div>
  );
}
