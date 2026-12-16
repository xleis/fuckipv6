import { BaseCombo, BaseNode, ExtensionCategory, register } from "@antv/g6";
import type { BaseComboStyleProps, BaseNodeStyleProps } from "@antv/g6";
import { Circle, Line, Rect, Text } from "@antv/g";
import type { Group } from "@antv/g";

export type NetworkCapabilityChipStyle = {
  text: string;
  fill: string;
  color: string;
};

export type NetworkMemberStyleProps = BaseNodeStyleProps & {
  cardFill: string;
  cardStroke: string;
  cardLineWidth: number;
  cardRadius: number;
  cardShadowColor: string;
  cardShadowBlur: number;
  cardShadowOffsetY: number;
  avatarFill: string;
  avatarStroke: string;
  avatarLineWidth: number;
  avatarGlyph: string;
  avatarGlyphFill: string;
  avatarSize: number;
  presenceFill: string;
  presenceStroke: string;
  nameText: string;
  nameFill: string;
  nameSize: number;
  nameWeight: number;
  metaText: string;
  metaFill: string;
  metaSize: number;
  badgeText?: string;
  badgeFill: string;
  badgeTextFill: string;
  badgeSize: number;
  chips: NetworkCapabilityChipStyle[];
  chipSize: number;
  fontFamily: string;
};

export type NetworkGroupStyleProps = BaseComboStyleProps & {
  boxFill: string;
  boxStroke: string;
  boxLineWidth: number;
  boxDash?: number[];
  boxRadius: number;
  accentFill: string;
  headerHeight: number;
  headerPad: number;
  dividerFill: string;
  titleText: string;
  titleFill: string;
  titleSize: number;
  titleWeight: number;
  countText: string;
  countFill: string;
  countSize: number;
  emptyText?: string;
  emptyFill: string;
  emptySize: number;
  fontFamily: string;
};

const MAX_CHIPS = 3;

let measureContext: CanvasRenderingContext2D | null = null;

function measureTextWidth(
  text: string,
  fontSize: number,
  fontFamily: string,
  fontWeight: number,
): number {
  if (typeof document !== "undefined") {
    if (!measureContext) {
      measureContext = document.createElement("canvas").getContext("2d");
    }
    if (measureContext) {
      measureContext.font = `${fontWeight} ${fontSize}px ${fontFamily}`;
      const width = measureContext.measureText(text).width;
      if (Number.isFinite(width) && width > 0) return width;
    }
  }
  return Array.from(text).reduce(
    (sum, char) =>
      sum + (/[\u2e80-\uffff]/.test(char) ? fontSize : fontSize * 0.58),
    0,
  );
}

function measureWidth(
  shape: Text | undefined,
  fallbackText: string,
  fontSize: number,
): number {
  if (!shape) return 0;
  const half = shape.getGeometryBounds().halfExtents[0] ?? 0;
  if (half > 0) return half * 2;
  return fallbackText.length * fontSize * 0.9;
}

export class NetworkMemberElement extends BaseNode<NetworkMemberStyleProps> {
  protected drawKeyShape(
    attributes: Required<NetworkMemberStyleProps>,
    container: Group,
  ) {
    const [width, height] = this.getSize(attributes);
    return this.upsert(
      "key",
      Rect,
      {
        x: -width / 2,
        y: -height / 2,
        width,
        height,
        radius: attributes.cardRadius,
        fill: attributes.cardFill,
        stroke: attributes.cardStroke,
        lineWidth: attributes.cardLineWidth,
        shadowColor: attributes.cardShadowColor,
        shadowBlur: attributes.cardShadowBlur,
        shadowOffsetY: attributes.cardShadowOffsetY,
      },
      container,
    );
  }

  render(
    attributes: Required<NetworkMemberStyleProps> = this.parsedAttributes,
    container: Group = this,
  ) {
    const [width] = this.getSize(attributes);
    const halfW = width / 2;
    const padX = 16;
    const avatarR = 18;
    const avatarCx = -halfW + padX + avatarR;
    const textX = avatarCx + avatarR + 12;
    const textMaxX = halfW - padX;
    const fontFamily = attributes.fontFamily;
    const hasChips = attributes.chips.length > 0;
    const nameY = hasChips ? -17 : -9;
    const metaY = hasChips ? 3 : 12;
    const chipCenterY = 23;

    this.drawKeyShape(attributes, container);

    this.upsert(
      "avatar-halo",
      Circle,
      {
        cx: avatarCx,
        cy: 0,
        r: avatarR + 5,
        fill: attributes.avatarStroke,
        fillOpacity: 0.12,
        pointerEvents: "none",
      },
      container,
    );

    this.upsert(
      "avatar",
      Circle,
      {
        cx: avatarCx,
        cy: 0,
        r: avatarR,
        fill: attributes.avatarFill,
        stroke: attributes.avatarStroke,
        lineWidth: attributes.avatarLineWidth,
        pointerEvents: "none",
      },
      container,
    );

    this.upsert(
      "avatar-glyph",
      Text,
      {
        x: avatarCx,
        y: 0,
        text: attributes.avatarGlyph,
        fill: attributes.avatarGlyphFill,
        fontSize: attributes.avatarSize,
        fontWeight: 600,
        fontFamily,
        textAlign: "center",
        textBaseline: "middle",
        pointerEvents: "none",
      },
      container,
    );

    this.upsert(
      "presence",
      Circle,
      {
        cx: avatarCx + 12,
        cy: 12,
        r: 4.5,
        fill: attributes.presenceFill,
        stroke: attributes.presenceStroke,
        lineWidth: 2,
        pointerEvents: "none",
      },
      container,
    );

    let badgeWidth = 0;
    if (attributes.badgeText) {
      const textWidth = measureTextWidth(
        attributes.badgeText,
        attributes.badgeSize,
        fontFamily,
        500,
      );
      const pillWidth = textWidth + 14;
      const pillHeight = attributes.badgeSize + 8;
      badgeWidth = pillWidth + 6;
      this.upsert(
        "badge-bg",
        Rect,
        {
          x: textMaxX - pillWidth,
          y: metaY - pillHeight / 2,
          width: pillWidth,
          height: pillHeight,
          radius: pillHeight / 2,
          fill: attributes.badgeFill,
          pointerEvents: "none",
        },
        container,
      );
      this.upsert(
        "badge",
        Text,
        {
          x: textMaxX - pillWidth / 2,
          y: metaY,
          text: attributes.badgeText,
          fill: attributes.badgeTextFill,
          fontSize: attributes.badgeSize,
          fontWeight: 500,
          fontFamily,
          textAlign: "center",
          textBaseline: "middle",
          pointerEvents: "none",
        },
        container,
      );
    } else {
      this.upsert("badge-bg", Rect, false, container);
      this.upsert("badge", Text, false, container);
    }

    this.upsert(
      "name",
      Text,
      {
        x: textX,
        y: nameY,
        text: attributes.nameText,
        fill: attributes.nameFill,
        fontSize: attributes.nameSize,
        fontWeight: attributes.nameWeight,
        fontFamily,
        textAlign: "start",
        textBaseline: "middle",
        wordWrap: true,
        wordWrapWidth: Math.max(24, textMaxX - textX),
        maxLines: 1,
        textOverflow: "ellipsis",
        pointerEvents: "none",
      },
      container,
    );

    this.upsert(
      "meta",
      Text,
      {
        x: textX,
        y: metaY,
        text: attributes.metaText,
        fill: attributes.metaFill,
        fontSize: attributes.metaSize,
        fontFamily,
        textAlign: "start",
        textBaseline: "middle",
        wordWrap: true,
        wordWrapWidth: Math.max(24, textMaxX - textX - badgeWidth),
        maxLines: 1,
        textOverflow: "ellipsis",
        pointerEvents: "none",
      },
      container,
    );

    const chipHeight = attributes.chipSize + 9;
    const chipGap = 6;
    let cursor = textX;
    for (let index = 0; index < MAX_CHIPS; index++) {
      const chip = attributes.chips[index];
      if (!chip) {
        this.upsert(`chip-bg-${index}`, Rect, false, container);
        this.upsert(`chip-text-${index}`, Text, false, container);
        continue;
      }
      const chipWidth =
        measureTextWidth(chip.text, attributes.chipSize, fontFamily, 500) + 14;
      if (cursor + chipWidth > textMaxX + 0.5) {
        this.upsert(`chip-bg-${index}`, Rect, false, container);
        this.upsert(`chip-text-${index}`, Text, false, container);
        continue;
      }
      this.upsert(
        `chip-bg-${index}`,
        Rect,
        {
          x: cursor,
          y: chipCenterY - chipHeight / 2,
          width: chipWidth,
          height: chipHeight,
          radius: chipHeight / 2,
          fill: chip.fill,
          pointerEvents: "none",
        },
        container,
      );
      this.upsert(
        `chip-text-${index}`,
        Text,
        {
          x: cursor + 7,
          y: chipCenterY,
          text: chip.text,
          fill: chip.color,
          fontSize: attributes.chipSize,
          fontWeight: 500,
          fontFamily,
          textAlign: "start",
          textBaseline: "middle",
          pointerEvents: "none",
        },
        container,
      );
      cursor += chipWidth + chipGap;
    }
  }
}

export class NetworkGroupElement extends BaseCombo<NetworkGroupStyleProps> {
  protected getKeySize(attributes: Required<NetworkGroupStyleProps>) {
    const [width, height] = this.getSize(attributes);
    return [width, height, 0] as [number, number, number];
  }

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
        radius: attributes.boxRadius,
        fill: attributes.boxFill,
        stroke: attributes.boxStroke,
        lineWidth: attributes.boxLineWidth,
        lineDash: attributes.boxDash,
        cursor: "pointer",
      },
      container,
    );
  }

  render(
    attributes: Required<NetworkGroupStyleProps> = this.parsedAttributes,
    container: Group = this,
  ) {
    const [width, height] = this.getKeySize(attributes);
    const halfW = width / 2;
    const halfH = height / 2;
    const top = -halfH;
    const headerH = attributes.headerHeight;
    const pad = attributes.headerPad;
    const fontFamily = attributes.fontFamily;
    const headerY = top + 1.5 + (headerH - 1.5) / 2;

    this.drawKeyShape(attributes, container);

    this.upsert(
      "accent",
      Rect,
      {
        x: -halfW,
        y: top,
        width,
        height: 3,
        fill: attributes.accentFill,
        pointerEvents: "none",
      },
      container,
    );

    this.upsert(
      "divider",
      Line,
      {
        x1: -halfW + 1,
        y1: top + headerH,
        x2: halfW - 1,
        y2: top + headerH,
        stroke: attributes.dividerFill,
        lineWidth: 1,
        pointerEvents: "none",
      },
      container,
    );

    const count = attributes.countText
      ? this.upsert(
          "count",
          Text,
          {
            x: halfW - pad,
            y: headerY,
            text: attributes.countText,
            fill: attributes.countFill,
            fontSize: attributes.countSize,
            fontFamily,
            textAlign: "end",
            textBaseline: "middle",
            pointerEvents: "none",
          },
          container,
        )
      : this.upsert("count", Text, false, container);
    const countWidth = attributes.countText
      ? measureWidth(count, attributes.countText, attributes.countSize) + 12
      : 0;

    this.upsert(
      "title",
      Text,
      {
        x: -halfW + pad,
        y: headerY,
        text: attributes.titleText,
        fill: attributes.titleFill,
        fontSize: attributes.titleSize,
        fontWeight: attributes.titleWeight,
        fontFamily,
        textAlign: "start",
        textBaseline: "middle",
        wordWrap: true,
        wordWrapWidth: Math.max(32, width - pad * 2 - countWidth),
        maxLines: 1,
        textOverflow: "ellipsis",
        pointerEvents: "none",
      },
      container,
    );

    if (attributes.emptyText) {
      const bodyTop = top + headerH;
      const bodyHeight = height - headerH;
      this.upsert(
        "empty",
        Text,
        {
          x: 0,
          y: bodyTop + bodyHeight / 2,
          text: attributes.emptyText,
          fill: attributes.emptyFill,
          fontSize: attributes.emptySize,
          fontFamily,
          textAlign: "center",
          textBaseline: "middle",
          wordWrap: true,
          wordWrapWidth: Math.max(40, width - pad * 2),
          maxLines: 2,
          textOverflow: "ellipsis",
          pointerEvents: "none",
        },
        container,
      );
    } else {
      this.upsert("empty", Text, false, container);
    }
  }
}

register(ExtensionCategory.NODE, "network-member", NetworkMemberElement);
register(ExtensionCategory.COMBO, "network-group", NetworkGroupElement);
