import { BaseCombo, BaseNode, ExtensionCategory, register } from "@antv/g6";
import type { BaseComboStyleProps, BaseNodeStyleProps } from "@antv/g6";
import { Circle, Line, Rect, Text } from "@antv/g";
import type { Group } from "@antv/g";

export type NetworkMemberStyleProps = BaseNodeStyleProps & {
  cardFill: string;
  cardStroke: string;
  cardLineWidth: number;
  cardRadius: number;
  ringStroke?: string;
  dotFill: string;
  nameText: string;
  nameFill: string;
  nameSize: number;
  nameWeight: number;
  metaText: string;
  metaFill: string;
  metaSize: number;
  badgeText?: string;
  badgeFill: string;
  badgeSize: number;
  fontFamily: string;
};

export type NetworkGroupStyleProps = BaseComboStyleProps & {
  boxFill: string;
  boxStroke: string;
  boxLineWidth: number;
  boxDash?: number[];
  boxRadius: number;
  headerHeight: number;
  headerPad: number;
  dividerFill: string;
  titleText: string;
  titleFill: string;
  titleSize: number;
  countText: string;
  countFill: string;
  countSize: number;
  emptyText?: string;
  emptyFill: string;
  emptySize: number;
  fontFamily: string;
};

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
      },
      container,
    );
  }

  render(
    attributes: Required<NetworkMemberStyleProps> = this.parsedAttributes,
    container: Group = this,
  ) {
    const [width, height] = this.getSize(attributes);
    const halfW = width / 2;
    const halfH = height / 2;
    const padX = 12;
    const left = -halfW + padX;
    const nameY = -halfH + 29;
    const metaY = -halfH + 50;
    const fontFamily = attributes.fontFamily;

    if (attributes.ringStroke) {
      this.upsert(
        "ring",
        Rect,
        {
          x: -halfW - 2,
          y: -halfH - 2,
          width: width + 4,
          height: height + 4,
          radius: attributes.cardRadius + 2,
          fill: "transparent",
          stroke: attributes.ringStroke,
          lineWidth: 1,
          pointerEvents: "none",
        },
        container,
      );
    } else {
      this.upsert("ring", Rect, false, container);
    }

    this.drawKeyShape(attributes, container);

    this.upsert(
      "dot",
      Circle,
      {
        cx: left + 4,
        cy: nameY,
        r: 4,
        fill: attributes.dotFill,
        pointerEvents: "none",
      },
      container,
    );

    const badge = attributes.badgeText
      ? this.upsert(
          "badge",
          Text,
          {
            x: halfW - padX,
            y: nameY,
            text: attributes.badgeText,
            fill: attributes.badgeFill,
            fontSize: attributes.badgeSize,
            fontFamily,
            textAlign: "end",
            textBaseline: "middle",
            pointerEvents: "none",
          },
          container,
        )
      : this.upsert("badge", Text, false, container);
    const badgeWidth = attributes.badgeText
      ? measureWidth(badge, attributes.badgeText, attributes.badgeSize) + 8
      : 0;

    const nameWidth = Math.max(
      24,
      width - padX * 2 - 16 - badgeWidth,
    );
    this.upsert(
      "name",
      Text,
      {
        x: left + 16,
        y: nameY,
        text: attributes.nameText,
        fill: attributes.nameFill,
        fontSize: attributes.nameSize,
        fontWeight: attributes.nameWeight,
        fontFamily,
        textAlign: "start",
        textBaseline: "middle",
        wordWrap: true,
        wordWrapWidth: nameWidth,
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
        x: left,
        y: metaY,
        text: attributes.metaText,
        fill: attributes.metaFill,
        fontSize: attributes.metaSize,
        fontFamily,
        textAlign: "start",
        textBaseline: "middle",
        wordWrap: true,
        wordWrapWidth: Math.max(24, width - padX * 2),
        maxLines: 1,
        textOverflow: "ellipsis",
        pointerEvents: "none",
      },
      container,
    );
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
    const headerY = top + headerH / 2;

    this.drawKeyShape(attributes, container);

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
        fontWeight: 500,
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
