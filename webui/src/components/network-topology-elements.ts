import { BaseCombo, BaseNode, ExtensionCategory, register } from "@antv/g6";
import type { BaseComboStyleProps, BaseNodeStyleProps } from "@antv/g6";
import { Circle, Image, Path, Rect, Text } from "@antv/g";
import type { Group } from "@antv/g";

export type NetworkMemberSegmentStyle = {
  d: string;
  stroke: string;
  lineWidth: number;
};

export type NetworkMemberStyleProps = BaseNodeStyleProps & {
  dotFill: string;
  dotStroke: string;
  dotLineWidth: number;
  dotRadius: number;
  hitRadius: number;
  ringRadius: number;
  ringStroke: string;
  ringLineWidth: number;
  segments: NetworkMemberSegmentStyle[];
  nameText: string;
  nameFill: string;
  nameSize: number;
  nameWeight: number;
  nameY: number;
  nameWidth: number;
  fontFamily: string;
  avatarImage: string;
  avatarEmoji: string;
};

export type NetworkGroupStyleProps = BaseComboStyleProps & {
  boxStroke: string;
  boxLineWidth: number;
  boxDash: number[];
  boxFill: string;
  boxFillOpacity: number;
  titleText: string;
  titleFill: string;
  titleSize: number;
  titleWeight: number;
  fontFamily: string;
};

const MAX_SEGMENTS = 4;
const AVATAR_CANVAS_SIZE = 128;
const circularAvatarCache = new Map<string, HTMLImageElement>();
const circularAvatarPending = new Map<string, Set<() => void>>();

function getCircularAvatarImage(
  src: string,
  onReady: () => void,
): HTMLImageElement | null {
  const cached = circularAvatarCache.get(src);
  if (cached) return cached;

  let listeners = circularAvatarPending.get(src);
  if (listeners) {
    listeners.add(onReady);
    return null;
  }

  listeners = new Set([onReady]);
  circularAvatarPending.set(src, listeners);

  const flush = () => {
    const callbacks = circularAvatarPending.get(src);
    circularAvatarPending.delete(src);
    callbacks?.forEach((cb) => cb());
  };

  if (typeof window === "undefined" || typeof document === "undefined") {
    circularAvatarPending.delete(src);
    return null;
  }

  const raw = new window.Image();
  raw.onload = () => {
    try {
      const canvas = document.createElement("canvas");
      canvas.width = AVATAR_CANVAS_SIZE;
      canvas.height = AVATAR_CANVAS_SIZE;
      const ctx = canvas.getContext("2d");
      if (!ctx) {
        circularAvatarCache.set(src, raw);
        flush();
        return;
      }
      ctx.beginPath();
      ctx.arc(
        AVATAR_CANVAS_SIZE / 2,
        AVATAR_CANVAS_SIZE / 2,
        AVATAR_CANVAS_SIZE / 2,
        0,
        Math.PI * 2,
      );
      ctx.closePath();
      ctx.clip();

      const sw = raw.naturalWidth || raw.width || AVATAR_CANVAS_SIZE;
      const sh = raw.naturalHeight || raw.height || AVATAR_CANVAS_SIZE;
      const side = Math.min(sw, sh);
      const sx = (sw - side) / 2;
      const sy = (sh - side) / 2;
      ctx.drawImage(
        raw,
        sx,
        sy,
        side,
        side,
        0,
        0,
        AVATAR_CANVAS_SIZE,
        AVATAR_CANVAS_SIZE,
      );

      const circular = new window.Image();
      circular.onload = () => {
        circularAvatarCache.set(src, circular);
        flush();
      };
      circular.onerror = () => {
        circularAvatarCache.set(src, raw);
        flush();
      };
      circular.src = canvas.toDataURL("image/png");
    } catch {
      circularAvatarCache.set(src, raw);
      flush();
    }
  };
  raw.onerror = () => {
    circularAvatarPending.delete(src);
  };
  raw.src = src;
  return null;
}

export class NetworkMemberElement extends BaseNode<NetworkMemberStyleProps> {
  protected drawKeyShape(
    attributes: Required<NetworkMemberStyleProps>,
    container: Group,
  ) {
    return this.upsert(
      "key",
      Circle,
      {
        cx: 0,
        cy: 0,
        r: attributes.hitRadius,
        fill: "transparent",
        fillOpacity: 0,
        pointerEvents: "all",
        cursor: "grab",
      },
      container,
    );
  }

  render(
    attributes: Required<NetworkMemberStyleProps> = this.parsedAttributes,
    container: Group = this,
  ) {
    const fontFamily = attributes.fontFamily;
    this.drawKeyShape(attributes, container);

    const segments = attributes.segments ?? [];
    const single = segments.length <= 1 ? segments[0] : undefined;
    if (single) {
      this.upsert(
        "ring",
        Circle,
        {
          cx: 0,
          cy: 0,
          r: attributes.ringRadius,
          fill: "transparent",
          stroke: single.stroke,
          lineWidth: single.lineWidth,
          pointerEvents: "none",
        },
        container,
      );
    } else if (segments.length === 0) {
      this.upsert(
        "ring",
        Circle,
        {
          cx: 0,
          cy: 0,
          r: attributes.ringRadius,
          fill: "transparent",
          stroke: attributes.ringStroke,
          lineWidth: attributes.ringLineWidth,
          pointerEvents: "none",
        },
        container,
      );
    } else {
      this.upsert("ring", Circle, false, container);
    }

    for (let index = 0; index < MAX_SEGMENTS; index++) {
      const segment = segments.length > 1 ? segments[index] : undefined;
      if (!segment) {
        this.upsert(`segment-${index}`, Path, false, container);
        continue;
      }
      this.upsert(
        `segment-${index}`,
        Path,
        {
          d: segment.d,
          fill: "transparent",
          stroke: segment.stroke,
          lineWidth: segment.lineWidth,
          lineCap: "butt",
          pointerEvents: "none",
        },
        container,
      );
    }

    const avatarRadius = Math.max(
      attributes.dotRadius,
      attributes.ringRadius - 2.5,
    );
    const circularImage = attributes.avatarImage
      ? getCircularAvatarImage(attributes.avatarImage, () => {
          this.render(this.parsedAttributes, this);
        })
      : null;

    if (circularImage || attributes.avatarEmoji) {
      this.upsert("dot", Circle, false, container);
      this.upsert("avatar-clip", Circle, false, container);
      if (circularImage) {
        this.upsert("avatar-emoji", Text, false, container);
        this.upsert(
          "avatar-image",
          Image,
          {
            x: -avatarRadius,
            y: -avatarRadius,
            width: avatarRadius * 2,
            height: avatarRadius * 2,
            src: circularImage,
            pointerEvents: "none",
          },
          container,
        );
      } else {
        this.upsert("avatar-image", Image, false, container);
        this.upsert(
          "avatar-emoji",
          Text,
          {
            x: 0,
            y: 0,
            text: attributes.avatarEmoji,
            fontSize: avatarRadius * 1.5,
            fontFamily,
            textAlign: "center",
            textBaseline: "middle",
            pointerEvents: "none",
          },
          container,
        );
      }
      this.upsert(
        "avatar-outline",
        Circle,
        {
          cx: 0,
          cy: 0,
          r: avatarRadius,
          fill: "transparent",
          stroke: attributes.dotStroke,
          lineWidth: 1,
          pointerEvents: "none",
        },
        container,
      );
    } else {
      this.upsert("avatar-image", Image, false, container);
      this.upsert("avatar-emoji", Text, false, container);
      this.upsert("avatar-clip", Circle, false, container);
      this.upsert("avatar-outline", Circle, false, container);
      this.upsert(
        "dot",
        Circle,
        {
          cx: 0,
          cy: 0,
          r: attributes.dotRadius,
          fill: attributes.dotFill,
          stroke: attributes.dotStroke,
          lineWidth: attributes.dotLineWidth,
          pointerEvents: "none",
        },
        container,
      );
    }

    this.upsert(
      "name",
      Text,
      {
        x: 0,
        y: attributes.nameY,
        text: attributes.nameText,
        fill: attributes.nameFill,
        fontSize: attributes.nameSize,
        fontWeight: attributes.nameWeight,
        fontFamily,
        textAlign: "center",
        textBaseline: "middle",
        wordWrap: true,
        wordWrapWidth: Math.max(40, attributes.nameWidth),
        maxLines: 1,
        textOverflow: "ellipsis",
        pointerEvents: "none",
      },
      container,
    );
  }
}

export class NetworkGroupElement extends BaseCombo<NetworkGroupStyleProps> {
  protected drawKeyShape(
    attributes: Required<NetworkGroupStyleProps>,
    container: Group,
  ) {
    const [width, height] = this.getKeySize(attributes);
    return this.upsert(
      "key",
      Rect,
      {
        x: -width / 2,
        y: -height / 2,
        width,
        height,
        radius: 0,
        fill: attributes.boxFill,
        fillOpacity: attributes.boxFillOpacity,
        stroke: attributes.boxStroke,
        lineWidth: attributes.boxLineWidth,
        lineDash: attributes.boxDash,
        lineCap: "butt",
        pointerEvents: "all",
        cursor: "grab",
      },
      container,
    );
  }

  render(
    attributes: Required<NetworkGroupStyleProps> = this.parsedAttributes,
    container: Group = this,
  ) {
    const [width, height] = this.getKeySize(attributes);
    this.drawKeyShape(attributes, container);
    this.upsert(
      "title",
      Text,
      {
        x: -width / 2 + 14,
        y: -height / 2 + 22,
        text: attributes.titleText,
        fill: attributes.titleFill,
        fontSize: attributes.titleSize,
        fontWeight: attributes.titleWeight,
        fontFamily: attributes.fontFamily,
        textAlign: "left",
        textBaseline: "middle",
        wordWrap: true,
        wordWrapWidth: Math.max(80, width - 28),
        maxLines: 1,
        textOverflow: "ellipsis",
        pointerEvents: "none",
      },
      container,
    );
  }
}

register(ExtensionCategory.NODE, "network-member", NetworkMemberElement);
register(ExtensionCategory.COMBO, "network-group", NetworkGroupElement);
