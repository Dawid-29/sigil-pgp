#pragma once

#include <QApplication>
#include <QColor>
#include <QPalette>
#include <QStyleHints>

namespace pgp{

inline void applyDesktopStyle(QApplication& app){
#if QT_VERSION >= QT_VERSION_CHECK(6, 8, 0)
    app.styleHints()->setColorScheme(Qt::ColorScheme::Dark);
#endif
    app.setStyle("Fusion");

    QPalette palette;
    const QColor text("#eeeeee");
    palette.setColor(QPalette::Window, QColor("#262626"));
    palette.setColor(QPalette::WindowText, text);
    palette.setColor(QPalette::Base, QColor("#1e1e1e"));
    palette.setColor(QPalette::AlternateBase, QColor("#242424"));
    palette.setColor(QPalette::Text, text);
    palette.setColor(QPalette::Button, QColor("#353535"));
    palette.setColor(QPalette::ButtonText, text);
    palette.setColor(QPalette::Light, QColor("#4b4b4b"));
    palette.setColor(QPalette::Midlight, QColor("#3d3d3d"));
    palette.setColor(QPalette::Mid, QColor("#333333"));
    palette.setColor(QPalette::Dark, QColor("#1a1a1a"));
    palette.setColor(QPalette::Shadow, QColor("#111111"));
    palette.setColor(QPalette::Highlight, QColor("#365c83"));
    palette.setColor(QPalette::Inactive, QPalette::Highlight, QColor("#344a60"));
    palette.setColor(QPalette::HighlightedText, Qt::white);
    palette.setColor(QPalette::Link, QColor("#9ec7ef"));
    palette.setColor(QPalette::LinkVisited, QColor("#c5afeb"));
    palette.setColor(QPalette::ToolTipBase, QColor("#353535"));
    palette.setColor(QPalette::ToolTipText, text);
    palette.setColor(QPalette::PlaceholderText, QColor("#b0b0b0"));

    const QColor disabled("#8c8c8c");
    palette.setColor(QPalette::Disabled, QPalette::Text, disabled);
    palette.setColor(QPalette::Disabled, QPalette::ButtonText, disabled);
    palette.setColor(QPalette::Disabled, QPalette::WindowText, disabled);
    app.setPalette(palette);
}

}
