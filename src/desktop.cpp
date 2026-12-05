#include <QAction>
#include <QAbstractItemModel>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QDateEdit>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFontDatabase>
#include <QFontMetrics>
#include <QFormLayout>
#include <QFrame>
#include <QFutureWatcher>
#include <QGridLayout>
#include <QHeaderView>
#include <QIcon>
#include <QItemSelectionModel>
#include <QKeySequence>
#include <QLabel>
#include <QLineEdit>
#include <QList>
#include <QMainWindow>
#include <QMenu>
#include <QMessageBox>
#include <QPainter>
#include <QPainterPath>
#include <QPlainTextEdit>
#include <QPixmap>
#include <QPointer>
#include <QPushButton>
#include <QScrollArea>
#include <QSettings>
#include <QStatusBar>
#include <QStringList>
#include <QTableWidget>
#include <QTabWidget>
#include <QTextDocument>
#include <QToolButton>
#include <QVBoxLayout>
#include <QtConcurrentRun>

#include <algorithm>
#include <exception>
#include <functional>
#include <initializer_list>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

#include "sigil/src/bridge.rs.h"
#include "desktop_style.h"

namespace{

using pgp::KeyEntry;
using pgp::KeyOperation;
using pgp::KeyProfile;
using pgp::ImportMode;
using pgp::OutputFile;
using pgp::Recipient;

constexpr auto AppName = "Sigil";
constexpr auto ExpiryDateFormat = "dd/MM/yyyy";
constexpr auto ThemeSetting = "appearance/theme";
constexpr auto DefaultTheme = "dark";
constexpr int DefaultWindowWidth = 1020;
constexpr int DefaultWindowHeight = 650;

QString toQt(const rust::String& text){
    return QString::fromUtf8(text.data(), static_cast<qsizetype>(text.size()));
}

rust::String toRust(const QString& text){
    return rust::String(text.toStdString());
}

QString displayName(const KeyEntry& key){
    return key.identities.empty() ? QString("Unnamed key") : toQt(key.identities.front().name);
}

QLabel* plainLabel(const QString& text, QWidget* parent){
    auto* label = new QLabel(text, parent);
    label->setTextFormat(Qt::PlainText);
    return label;
}

QPlainTextEdit* readOnlyText(const QString& contents, QWidget* parent){
    auto* text = new QPlainTextEdit(contents, parent);
    text->setReadOnly(true);
    text->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    return text;
}

template<typename Callback>
QPushButton* button(QBoxLayout* layout, const QString& name, QWidget* parent, Callback callback){
    auto* control = new QPushButton(name, parent);
    layout->addWidget(control);
    QObject::connect(control, &QPushButton::clicked, parent, std::move(callback));
    return control;
}

class ToolbarButton final : public QToolButton{
public:
    enum class Symbol{Refresh, Cog, Information};

    ToolbarButton(Symbol symbol, const QString& name, QWidget* parent)
        : QToolButton(parent), symbol_(symbol){
        setFixedSize(30, 25);
        setFocusPolicy(Qt::StrongFocus);
        setToolTip(name);
        setAccessibleName(name);
    }

protected:
    void paintEvent(QPaintEvent* event) override{
        QToolButton::paintEvent(event);
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing);
        painter.translate(width()/2.0, height()/2.0);
        const auto group = isEnabled() ? QPalette::Active : QPalette::Disabled;
        const auto color = palette().color(group, QPalette::ButtonText);

        if(symbol_==Symbol::Cog){
            painter.setPen(Qt::NoPen);
            painter.setBrush(color);
            painter.save();
            for(int tooth = 0; tooth<8; ++tooth){
                painter.drawRoundedRect(QRectF(-1.25, -7.5, 2.5, 3.4), 0.45, 0.45);
                painter.rotate(45);
            }
            painter.restore();

            QPainterPath ring;
            ring.addEllipse(QPointF(), 5.8, 5.8);
            ring.addEllipse(QPointF(), 2.6, 2.6);
            painter.drawPath(ring);
        }else if(symbol_==Symbol::Refresh){
            painter.setPen(QPen(color, 1.5, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
            painter.drawArc(QRectF(-6, -6, 12, 12), 32*16, 300*16);
            QPainterPath arrowhead;
            arrowhead.moveTo(2, -3.2);
            arrowhead.lineTo(5.1, -3.2);
            arrowhead.lineTo(5.1, -6.3);
            painter.drawPath(arrowhead);
        }else{
            painter.setPen(QPen(color, 1.4, Qt::SolidLine, Qt::RoundCap));
            painter.drawEllipse(QPointF(), 6.5, 6.5);
            painter.drawPoint(QPointF(0, -3.2));
            painter.drawLine(QPointF(0, -0.5), QPointF(0, 3.3));
        }
    }

private:
    Symbol symbol_;
};

struct Field{
    QString label;
    QString initial;
    bool password;
    QStringList options;
    QStringList optionNotes;
    QDate date;
    bool noExpiry = false;

    Field(QString label, QString initial = {}, bool password = false, QStringList options = {}, QStringList optionNotes = {})
        : label(std::move(label)), initial(std::move(initial)),
          password(password), options(std::move(options)), optionNotes(std::move(optionNotes)){}

    Field(QDate date, QString label, bool noExpiry = false)
        : label(std::move(label)), password(false), date(date), noExpiry(noExpiry){}
};

std::optional<QStringList> askForm(
    QWidget* parent, const QString& title, const QString& accept,
    const QString& help, std::initializer_list<Field> fields,
    std::function<bool(QDialog*, const QStringList&)> validate = {}
){
    QDialog dialog(parent);
    dialog.setWindowTitle(title);
    dialog.setMinimumWidth(450);
    auto* layout = new QVBoxLayout(&dialog);
    if(!help.isEmpty()){
        auto* instruction = plainLabel(help, &dialog);
        instruction->setWordWrap(true);
        instruction->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
        layout->addWidget(instruction);
    }

    auto* form = new QFormLayout;
    layout->addLayout(form);
    std::vector<std::function<QString()>> values;
    for(const auto& field : fields){
        if(field.date.isValid()){
            auto* expiry = new QWidget(&dialog);
            auto* row = new QHBoxLayout(expiry);
            row->setContentsMargins(0, 0, 0, 0);
            auto* picker = new QDateEdit(field.date, expiry);
            picker->setDisplayFormat(ExpiryDateFormat);
            picker->setCalendarPopup(true);
            picker->setKeyboardTracking(false);
            picker->setMinimumDate(QDateTime::currentDateTimeUtc().date());
            picker->setAccessibleName("Expiry date in UTC");
            picker->setToolTip("The key expires at the end of the selected date in UTC.");
            auto* noExpiry = new QCheckBox("No expiry", expiry);
            QObject::connect(noExpiry, &QCheckBox::toggled, picker, &QDateEdit::setDisabled);
            noExpiry->setChecked(field.noExpiry);
            row->addWidget(picker);
            row->addWidget(noExpiry);
            row->addStretch();
            form->addRow(field.label, expiry);
            values.emplace_back([picker, noExpiry]{
                return noExpiry->isChecked() ? QString("never")
                    : picker->date().toString(Qt::ISODate) + "T23:59:59Z";
            });
        }else if(!field.options.isEmpty()){
            auto* picker = new QComboBox(&dialog);
            picker->addItems(field.options);
            form->addRow(field.label, picker);
            if(!field.optionNotes.isEmpty()){
                auto* note = new QLabel(&dialog);
                note->setTextFormat(Qt::RichText);
                note->setWordWrap(true);
                note->setMargin(9);
                note->setFrameShape(QFrame::StyledPanel);
                note->setBackgroundRole(QPalette::Base);
                note->setAutoFillBackground(true);
                note->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
                form->addRow(note);
                const auto updateNote = [note, notes = field.optionNotes, layout, &dialog](int index){
                    const auto text = notes.value(index);
                    note->setText(text);
                    note->setVisible(!text.isEmpty());
                    if(dialog.isVisible()){
                        layout->activate();
                        const int width = dialog.width();
                        const int height = layout->totalHeightForWidth(width);
                        dialog.resize(width, height>=0 ? height : dialog.sizeHint().height());
                    }
                };
                QObject::connect(picker, &QComboBox::currentIndexChanged, note, updateNote);
                updateNote(picker->currentIndex());
            }
            values.emplace_back([picker]{return picker->currentText();});
        }else{
            auto* entry = new QLineEdit(field.initial, &dialog);
            entry->setObjectName("formEntry");
            if(field.password){
                entry->setEchoMode(QLineEdit::Password);
            }
            form->addRow(field.label, entry);
            values.emplace_back([entry]{return entry->text();});
        }
    }

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    auto* confirm = buttons->button(QDialogButtonBox::Ok);
    confirm->setText(accept);
    QStringList result;
    QObject::connect(buttons, &QDialogButtonBox::accepted, &dialog, [&]{
        result.clear();
        for(const auto& value : values){
            result.append(value());
        }
        if(!validate || validate(&dialog, result)){
            dialog.accept();
        }
    });
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    layout->addWidget(buttons);
    if(dialog.exec()!=QDialog::Accepted){
        return std::nullopt;
    }
    return result;
}

template<typename T>
struct Outcome{
    std::optional<T> value;
    QString error;
};

enum KeyColumn{
    NameColumn,
    CertificationColumn,
    ValidFromColumn,
    ValidToColumn,
    FingerprintColumn,
    KeyColumnCount,
};

void setDefaultKeyColumnWidths(QHeaderView* header){
    const QFontMetrics fingerprintFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    header->resizeSection(NameColumn, 205);
    header->resizeSection(CertificationColumn, 115);
    header->resizeSection(ValidFromColumn, 110);
    header->resizeSection(ValidToColumn, 160);
    header->resizeSection(FingerprintColumn, fingerprintFont.horizontalAdvance(QString(40, '0')) + 24);
}

struct KeyTab{
    QTableWidget* table = nullptr;
    QLineEdit* search = nullptr;
    QLabel* feedback = nullptr;
};

enum class EncryptionMode{
    OptionalSignature,
    RequireSignature,
};

struct EncryptionOptions{
    std::vector<Recipient> recipients;
    rust::String signer;
};

struct UnlockPrompt{
    QString title = "Passphrase required";
    QString action = "Unlock";
    QString help = "Enter the passphrase for the OpenPGP key.";
    std::function<void(const QString&)> onError = {};
};

QString tableName(const QString& identity){
    if(identity.endsWith('>')){
        const auto email = identity.lastIndexOf(" <");
        if(email>0){return identity.left(email).trimmed();}
        if(identity.startsWith('<')){return identity.mid(1, identity.size()-2);}
    }
    return identity;
}

class Desktop final : public QMainWindow{
public:
    Desktop(){
        pgp::applyDesktopTheme(*qApp, settings_.value(ThemeSetting, DefaultTheme).toString());
        setWindowTitle(AppName);
        resize(DefaultWindowWidth, DefaultWindowHeight);
        auto* central = new QWidget(this);
        auto* outer = new QVBoxLayout(central);
        outer->setContentsMargins(8, 8, 8, 4);
        setCentralWidget(central);

        tabs_ = new QTabWidget(this);
        tabs_->setObjectName("workspaceTabs");
        auto* controls = new QWidget(tabs_);
        auto* actions = new QHBoxLayout(controls);
        actions->setContentsMargins(0, 0, 0, 0);
        actions->setSpacing(6);
        const auto addToolbarButton = [this, actions, controls](ToolbarButton::Symbol symbol, const QString& name, auto activate){
            auto* control = new ToolbarButton(symbol, name, controls);
            connect(control, &QToolButton::clicked, this, std::move(activate));
            actions->addWidget(control);
            return control;
        };
        refreshButton_ = addToolbarButton(ToolbarButton::Symbol::Refresh, "Refresh keys", [this]{refresh();});
        refreshButton_->setShortcut(QKeySequence(Qt::Key_F5));
        addToolbarButton(ToolbarButton::Symbol::Cog, "Settings", [this]{showSettings();});
        addToolbarButton(ToolbarButton::Symbol::Information, "About Sigil", [this]{showAbout();});
        tabs_->setCornerWidget(controls);
        outer->addWidget(tabs_, 1);
        addKeyTab(true);
        addKeyTab(false);
        addNotepad();
        addFiles();
        restoreGeometry(settings_.value("layout/window").toByteArray());
        statusBar()->showMessage("Loading Sequoia stores…");
    }

    void refresh(std::function<void()> next = {}, const QString& message = {}){
        runTask<rust::Vec<KeyEntry>>(pgp::list_keys, [this, next = std::move(next), message](auto keys){
            const auto personal = selectedFingerprint(personal_.table);
            const auto contact = selectedFingerprint(contacts_.table);
            keys_ = std::move(keys);
            fillTable(personal_, true, personal);
            fillTable(contacts_, false, contact);
            const auto count = std::count_if(keys_.begin(), keys_.end(), [](const KeyEntry& key){
                return key.personal;
            });
            const auto contacts = keys_.size() - static_cast<std::size_t>(count);
            const auto personalCount = count==1 ? QString("1 personal key") : QString("%1 personal keys").arg(count);
            const auto contactCount = contacts==1 ? QString("1 contact") : QString("%1 contacts").arg(contacts);
            statusBar()->showMessage(message.isEmpty() ? personalCount + " · " + contactCount : message);
            if(next){
                next();
            }
        });
    }

protected:
    void closeEvent(QCloseEvent* event) override{
        saveLayout();
        settings_.sync();
        QMainWindow::closeEvent(event);
    }

private:
    void saveLayout(){
        settings_.setValue("layout/window", saveGeometry());
        settings_.setValue("layout/personalColumns", personal_.table->horizontalHeader()->saveState());
        settings_.setValue("layout/contactColumns", contacts_.table->horizontalHeader()->saveState());
    }

    void showSettings(){
        QDialog dialog(this);
        dialog.setWindowTitle("Settings");
        dialog.setMinimumWidth(360);
        auto* layout = new QVBoxLayout(&dialog);
        auto* form = new QFormLayout;
        auto* theme = new QComboBox(&dialog);
        theme->addItem("Dark", "dark");
        theme->addItem("Light", "light");
        theme->addItem("Follow system", "system");
        theme->setCurrentIndex(std::max(0, theme->findData(settings_.value(ThemeSetting, DefaultTheme).toString())));
        form->addRow("Theme", theme);
        layout->addLayout(form);

        auto* reset = new QCheckBox("Reset window size and key column widths", &dialog);
        layout->addWidget(reset);
        auto* buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel, &dialog);
        connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        layout->addWidget(buttons);
        if(dialog.exec()!=QDialog::Accepted){
            return;
        }

        const auto selected = theme->currentData().toString();
        if(selected!=settings_.value(ThemeSetting, DefaultTheme).toString()){
            pgp::applyDesktopTheme(*qApp, selected);
            settings_.setValue(ThemeSetting, selected);
        }
        if(reset->isChecked()){
            if(isMaximized() || isFullScreen()){
                showNormal();
            }
            resize(DefaultWindowWidth, DefaultWindowHeight);
            setDefaultKeyColumnWidths(personal_.table->horizontalHeader());
            setDefaultKeyColumnWidths(contacts_.table->horizontalHeader());
            saveLayout();
        }
        settings_.sync();
        statusBar()->showMessage("Settings saved.");
    }

    void showAbout(){
        QDialog dialog(this);
        dialog.setWindowTitle("About Sigil");
        dialog.setMinimumWidth(520);
        auto* layout = new QVBoxLayout(&dialog);
        auto* form = new QFormLayout;
        form->setRowWrapPolicy(QFormLayout::WrapLongRows);
        const auto addField = [&](const QString& title, const QString& value){
            auto* field = plainLabel(value, &dialog);
            field->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
            field->setWordWrap(true);
            form->addRow(title, field);
            return field;
        };
        addField("Sigil version", QCoreApplication::applicationVersion());
        auto* version = addField("Sequoia sq version", "Checking…");
        auto* keyStore = addField("Secret key store", "Checking…");
        auto* certStore = addField("Certificate store", "Checking…");
        layout->addLayout(form);

        auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close, &dialog);
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        layout->addWidget(buttons);

        QFutureWatcher<pgp::SequoiaDetails> watcher;
        connect(&watcher, &QFutureWatcher<pgp::SequoiaDetails>::finished, &dialog, [&watcher, version, keyStore, certStore]{
            const auto details = watcher.result();
            const auto showValue = [](QLabel* label, const rust::String& value){
                label->setText(value.empty() ? QString("Unavailable") : toQt(value));
            };
            showValue(version, details.version);
            showValue(keyStore, details.key_store);
            showValue(certStore, details.certificate_store);
        });
        watcher.setFuture(QtConcurrent::run(pgp::sequoia_details));
        dialog.exec();
    }

    template<typename T, typename Work, typename Complete>
    void runTask(Work work, Complete complete, bool refreshOnError = false,
        std::function<void(const QString&)> onError = {}){
        setBusy(true);
        auto* watcher = new QFutureWatcher<Outcome<T>>(this);
        connect(watcher, &QFutureWatcher<Outcome<T>>::finished, this,
            [this, watcher, complete = std::move(complete), refreshOnError, onError = std::move(onError)]{
                auto result = watcher->result();
                watcher->deleteLater();
                setBusy(false);
                if(result.value){
                    complete(std::move(*result.value));
                }else{
                    if(onError){
                        onError(result.error);
                    }else{
                        showError(result.error);
                    }
                    if(refreshOnError){
                        refresh();
                    }
                }
            });
        watcher->setFuture(QtConcurrent::run([work = std::move(work)]() mutable -> Outcome<T>{
            try{
                return {work(), {}};
            }catch(const std::exception& error){
                return {std::nullopt, QString::fromUtf8(error.what())};
            }
        }));
    }

    template<typename Work>
    void perform(Work work, QString message, bool updateKeys = false){
        runTask<QString>([work = std::move(work), message]{
            work();
            return message;
        }, [this, updateKeys](const QString& result){
            finishOperation(result, updateKeys);
        }, updateKeys);
    }

    template<typename Work>
    void performUnlockable(Work work, QString message, bool updateKeys = false){
        tryUnlock(std::move(work), [this, message = std::move(message), updateKeys](const KeyOperation&){
            finishOperation(message, updateKeys);
        }, {}, updateKeys);
    }

    void finishOperation(const QString& message, bool updateKeys){
        if(updateKeys){
            refresh({}, message);
        }else{
            statusBar()->showMessage(message);
        }
    }

    void setBusy(bool busy){
        tabs_->setEnabled(!busy);
        refreshButton_->setEnabled(!busy);
        statusBar()->showMessage(busy ? "Working…" : "Ready");
    }

    void showText(const QString& title, const QString& contents){
        QDialog dialog(this);
        dialog.setWindowTitle(title);
        dialog.resize(650, 390);
        auto* layout = new QVBoxLayout(&dialog);
        layout->addWidget(readOnlyText(contents, &dialog), 1);
        auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close, &dialog);
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        layout->addWidget(buttons);
        dialog.exec();
    }

    void showError(const QString& message){
        statusBar()->showMessage("Operation did not complete.");
        showText(AppName, message);
    }

    static QString selectedFingerprint(QTableWidget* table){
        const int row = table->currentRow();
        if(row<0 || table->isRowHidden(row) || !table->item(row, FingerprintColumn)){
            return {};
        }
        return table->item(row, FingerprintColumn)->text();
    }

    std::optional<KeyEntry> selectedKey(bool personal){
        const auto fingerprint = selectedFingerprint(personal ? personal_.table : contacts_.table);
        const auto key = std::find_if(keys_.begin(), keys_.end(), [&](const KeyEntry& entry){
            return entry.personal==personal && toQt(entry.fingerprint)==fingerprint;
        });
        if(key==keys_.end()){
            statusBar()->showMessage("Select a key first.");
            return std::nullopt;
        }
        return *key;
    }

    static void filterKeys(const KeyTab& tab, bool personal){
        auto* table = tab.table;
        const auto query = tab.search->text().trimmed();
        auto fingerprintQuery = query.simplified();
        fingerprintQuery.remove(' ');
        bool anyVisible = false;
        for(int row = 0; row<table->rowCount(); ++row){
            const auto* name = table->item(row, NameColumn);
            const auto* fingerprint = table->item(row, FingerprintColumn);
            const bool match = query.isEmpty()
                || (name && name->data(Qt::UserRole).toString().contains(query, Qt::CaseInsensitive))
                || (fingerprint && fingerprint->text().contains(fingerprintQuery, Qt::CaseInsensitive));
            table->setRowHidden(row, !match);
            anyVisible = anyVisible || match;
        }
        if(table->currentRow()>=0 && table->isRowHidden(table->currentRow())){
            table->selectionModel()->clear();
        }
        tab.feedback->setText(table->rowCount()==0
            ? (personal ? "Generate or import a personal key." : "Import a public certificate to add a contact.")
            : "No matching keys.");
        tab.feedback->setVisible(!anyVisible);
    }

    void fillTable(const KeyTab& tab, bool personal, const QString& selected){
        auto* table = tab.table;
        table->setSortingEnabled(false);
        table->setRowCount(0);
        for(const auto& key : keys_){
            if(key.personal!=personal){
                continue;
            }
            const int row = table->rowCount();
            table->insertRow(row);
            const auto fingerprint = toQt(key.fingerprint);
            const auto certified = std::find_if(key.identities.begin(), key.identities.end(),
                [](const pgp::Identity& identity){return identity.authenticated;});
            const bool isCertified = certified!=key.identities.end();
            const auto identity = isCertified ? toQt(certified->name) : displayName(key);
            auto* nameItem = new QTableWidgetItem(tableName(identity));
            nameItem->setToolTip(identity);
            QStringList identityLabels{nameItem->text()};
            for(const auto& userId : key.identities){
                identityLabels.append(toQt(userId.name));
            }
            nameItem->setData(Qt::UserRole, identityLabels.join('\n'));
            table->setItem(row, NameColumn, nameItem);
            auto* certification = new QTableWidgetItem(isCertified ? "certified" : "not certified");
            certification->setToolTip(isCertified ? "This identity is authenticated in Sequoia."
                : "This identity has no authenticated binding in Sequoia.");
            table->setItem(row, CertificationColumn, certification);

            const auto validFrom = toQt(key.valid_from);
            table->setItem(row, ValidFromColumn, new QTableWidgetItem(validFrom.isEmpty() ? "—" : validFrom));
            auto validTo = toQt(key.valid_to);
            const auto blocked = toQt(key.encryption_block).toLower();
            if(validTo.isEmpty()){
                validTo = blocked.isEmpty() && !validFrom.isEmpty() ? QString("No expiry") : QString("—");
            }
            if(!blocked.isEmpty()){
                validTo += " (" + blocked + ")";
            }
            auto* validToItem = new QTableWidgetItem(validTo);
            validToItem->setToolTip(toQt(key.status));
            table->setItem(row, ValidToColumn, validToItem);

            auto* fingerprintItem = new QTableWidgetItem(fingerprint);
            fingerprintItem->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
            fingerprintItem->setToolTip(fingerprint);
            fingerprintItem->setData(Qt::UserRole, key.revoked);
            table->setItem(row, FingerprintColumn, fingerprintItem);
        }
        table->setSortingEnabled(true);
        filterKeys(tab, personal);
        for(int row = 0; row<table->rowCount(); ++row){
            if(!table->isRowHidden(row) && table->item(row, FingerprintColumn)->text()==selected){
                table->selectRow(row);
                break;
            }
        }
    }

    void addKeyTab(bool personal){
        auto* page = new QWidget(tabs_);
        auto* layout = new QVBoxLayout(page);
        auto* tools = new QHBoxLayout;
        layout->addLayout(tools);
        if(personal){
            button(tools, "New key…", page, [this]{newKey();});
            button(tools, "Import secret key…", page, [this]{importKey(ImportMode::SecretKey);});
        }else{
            button(tools, "Import certificate…", page, [this]{importKey(ImportMode::Certificate);});
            button(tools, "Paste certificate…", page, [this]{pasteCertificate();});
        }
        tools->addStretch();
        auto* search = new QLineEdit(page);
        search->setObjectName("keySearch");
        search->setAccessibleName(personal ? "Search personal keys" : "Search contacts");
        search->setPlaceholderText("Search name, email, or fingerprint");
        search->setClearButtonEnabled(true);
        search->setMinimumWidth(220);
        search->setMaximumWidth(330);
        tools->addWidget(search, 1);

        auto* table = new QTableWidget(page);
        table->setObjectName("keyTable");
        table->setColumnCount(KeyColumnCount);
        table->setHorizontalHeaderLabels({"Name", "Certification", "Valid From", "Valid To", "Fingerprint"});
        auto* header = table->horizontalHeader();
        header->setSectionResizeMode(QHeaderView::Interactive);
        header->setStretchLastSection(false);
        setDefaultKeyColumnWidths(header);
        header->restoreState(settings_.value(personal ? "layout/personalColumns" : "layout/contactColumns").toByteArray());
        header->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
        header->setHighlightSections(false);
        table->verticalHeader()->hide();
        table->verticalHeader()->setDefaultSectionSize(table->fontMetrics().height() + 10);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setSelectionMode(QAbstractItemView::SingleSelection);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->setAlternatingRowColors(true);
        table->setShowGrid(false);
        table->setAccessibleName(personal ? "Personal keys" : "Contact certificates");
        connect(table, &QTableWidget::cellDoubleClicked, this, [this, personal]{showDetails(personal);});
        layout->addWidget(table, 1);

        auto* empty = plainLabel({}, page);
        empty->setObjectName("emptyKeys");
        empty->hide();
        layout->addWidget(empty);
        const KeyTab tab{table, search, empty};
        connect(search, &QLineEdit::textChanged, table, [tab, personal]{filterKeys(tab, personal);});
        connect(table->model(), &QAbstractItemModel::layoutChanged, table, [tab, personal]{filterKeys(tab, personal);});
        auto* actions = new QHBoxLayout;
        layout->addLayout(actions);
        QList<QAction*> quickActions;
        const auto addQuickAction = [this, page, actions, &quickActions](const QString& title, auto callback){
            auto* action = new QAction(title, page);
            action->setIconText(title);
            connect(action, &QAction::triggered, this, std::move(callback));
            auto* control = new QToolButton(page);
            control->setDefaultAction(action);
            control->setToolButtonStyle(Qt::ToolButtonTextOnly);
            actions->addWidget(control);
            quickActions.append(action);
        };
        addQuickAction("Details", [this, personal]{showDetails(personal);});
        addQuickAction("Verify identity…", [this, personal]{verifyIdentity(personal);});
        addQuickAction("Export public key…", [this, personal]{exportPublic(personal);});

        auto* moreMenu = new QMenu(page);
        moreMenu->setToolTipsVisible(true);
        auto* more = new QPushButton("More actions", page);
        more->setMenu(moreMenu);
        actions->addWidget(more);
        actions->addStretch();
        QList<QAction*> advancedActions;
        QList<QAction*> destructiveActions;
        if(personal){
            advancedActions.append(moreMenu->addAction("Manage identities…", this, [this]{
                if(const auto key = selectedKey(true)){
                    manageIdentities(key->fingerprint);
                }
            }));
            advancedActions.append(moreMenu->addAction("Change passphrase…", this, [this]{changePassphrase();}));
            advancedActions.append(moreMenu->addAction("Change expiry…", this, [this]{changeExpiry();}));
            advancedActions.append(moreMenu->addAction("Back up secret key…", this, [this]{backupKey();}));
            advancedActions.append(moreMenu->addAction("Save emergency revocation file…", this, [this]{saveRecovery();}));
            moreMenu->addSeparator();
            moreMenu->addAction("Import revocation file…", this, [this]{importKey(ImportMode::Revocation);});
            moreMenu->addSeparator();
            destructiveActions.append(moreMenu->addAction("Revoke…", this, [this]{revokeKey();}));
            personal_ = tab;
        }else{
            advancedActions.append(moreMenu->addAction("Undo identity verification…", this, [this]{undoIdentityVerification();}));
            moreMenu->addSeparator();
            contacts_ = tab;
        }
        auto* remove = moreMenu->addAction("Delete permanently…", this, [this, personal]{deleteKey(personal);});
        const auto updateActions = [table, more, remove, personal,
            selectionActions = quickActions + advancedActions + destructiveActions](const QModelIndex& current){
            const auto* fingerprint = current.isValid() && !table->isRowHidden(current.row())
                ? table->item(current.row(), FingerprintColumn) : nullptr;
            const bool needsRevocation = personal && fingerprint && !fingerprint->data(Qt::UserRole).toBool();
            for(auto* action : selectionActions){
                action->setEnabled(fingerprint);
            }
            more->setEnabled(personal || fingerprint);
            remove->setEnabled(fingerprint && !needsRevocation);
            remove->setToolTip(needsRevocation ? "Revoke this personal key before deleting it." : QString());
        };
        connect(table->selectionModel(), &QItemSelectionModel::currentChanged, table, updateActions);
        updateActions({});
        destructiveActions.append(remove);
        table->setContextMenuPolicy(Qt::CustomContextMenu);
        connect(table, &QTableWidget::customContextMenuRequested, table,
            [this, table, quickActions, advancedActions, destructiveActions](const QPoint& position){
                const auto index = table->indexAt(position);
                if(!index.isValid()){
                    return;
                }
                table->setCurrentCell(index.row(), index.column(),
                    QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);

                QMenu menu(table);
                menu.setToolTipsVisible(true);
                auto* copy = menu.addAction("Copy fingerprint");
                connect(copy, &QAction::triggered, this, [this, fingerprint = selectedFingerprint(table)]{
                    QApplication::clipboard()->setText(fingerprint);
                    statusBar()->showMessage("Fingerprint copied.", 3000);
                });
                for(const auto& group : {quickActions, advancedActions, destructiveActions}){
                    if(!group.isEmpty()){
                        menu.addSeparator();
                        menu.addActions(group);
                    }
                }
                menu.exec(table->viewport()->mapToGlobal(position));
            });
        tabs_->addTab(page, personal ? "My Keys" : "Contacts");
    }

    void addNotepad(){
        auto* page = new QWidget(tabs_);
        auto* layout = new QVBoxLayout(page);
        auto* tools = new QHBoxLayout;
        layout->addLayout(tools);
        button(tools, "Encrypt text…", page,
            [this]{refresh([this]{encryptText(EncryptionMode::OptionalSignature);});});
        button(tools, "Encrypt and sign…", page,
            [this]{refresh([this]{encryptText(EncryptionMode::RequireSignature);});});
        button(tools, "Decrypt text…", page, [this]{decryptText();});
        button(tools, "Copy text", page, [this]{
            QApplication::clipboard()->setText(notes_->toPlainText());
            statusBar()->showMessage("Copied notepad text.");
        });
        button(tools, "Clear", page, [this]{notes_->clear();});
        tools->addStretch();
        notes_ = new QPlainTextEdit(page);
        notes_->setObjectName("openPgpEditor");
        notes_->document()->setDocumentMargin(8);
        notes_->setPlaceholderText("Type text to encrypt, or paste an armored OpenPGP message to decrypt.");
        notes_->setAccessibleName("OpenPGP notepad");
        notes_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
        layout->addWidget(notes_, 1);
        tabs_->addTab(page, "Notepad");
    }

    template<typename Callback>
    void addFileAction(QGridLayout* grid, QWidget* page, int row, const QString& title,
        const QString& description, Callback callback){
        auto* control = new QPushButton(title, page);
        connect(control, &QPushButton::clicked, this, std::move(callback));
        auto* text = plainLabel(description, page);
        text->setWordWrap(true);
        grid->addWidget(control, row, 0);
        grid->addWidget(text, row, 1);
    }

    void addFiles(){
        auto* page = new QWidget(tabs_);
        auto* list = new QVBoxLayout(page);
        auto* grid = new QGridLayout;
        grid->setHorizontalSpacing(12);
        grid->setColumnStretch(1, 1);
        list->addLayout(grid);
        addFileAction(grid, page, 0, "Encrypt file…", "Choose recipients and optionally sign the file.",
            [this]{refresh([this]{encryptFile(EncryptionMode::OptionalSignature);});});
        addFileAction(grid, page, 1, "Encrypt and sign file…", "Save one encrypted file with your signature inside.",
            [this]{refresh([this]{encryptFile(EncryptionMode::RequireSignature);});});
        addFileAction(grid, page, 2, "Decrypt file…", "Save a decrypted copy of an OpenPGP file.",
            [this]{decryptFile();});
        addFileAction(grid, page, 3, "Sign file…", "Create a detached signature.",
            [this]{refresh([this]{signFile();});});
        addFileAction(grid, page, 4, "Verify signature…", "Check a file against its detached signature.",
            [this]{verifyFile();});
        list->addStretch();
        tabs_->addTab(page, "Files");
    }

    std::optional<OutputFile> chooseOutput(const QString& title, const QString& name, const QString& input = {}){
        const auto destination = QFileDialog::getSaveFileName(
            this, title, name, {}, nullptr, QFileDialog::DontConfirmOverwrite);
        if(destination.isEmpty()){
            return std::nullopt;
        }
        const QFileInfo target(destination);
        const bool exists = target.exists();
        if(target.isSymLink() || (exists && !target.isFile())){
            showError("Choose a regular file or a new filename.");
            return std::nullopt;
        }
        if(exists && !input.isEmpty()
            && QFileInfo(input).canonicalFilePath()==target.canonicalFilePath()){
            showError("Choose a different destination to preserve the input file.");
            return std::nullopt;
        }
        if(exists){
            QMessageBox confirmation(QMessageBox::Question, "Replace existing file?",
                "Replace the existing output file?", QMessageBox::Yes | QMessageBox::Cancel, this);
            confirmation.setInformativeText(destination);
            confirmation.setTextFormat(Qt::PlainText);
            confirmation.setDefaultButton(QMessageBox::Cancel);
            if(confirmation.exec()!=QMessageBox::Yes){
                return std::nullopt;
            }
        }
        return OutputFile{toRust(destination), exists};
    }

    void importKey(ImportMode mode){
        const QString title = mode==ImportMode::SecretKey ? "Choose a secret key file"
            : mode==ImportMode::Revocation ? "Choose a revocation file" : "Choose a public certificate file";
        const auto path = QFileDialog::getOpenFileName(this, title);
        if(!path.isEmpty()){
            previewImport([file = toRust(path), mode]{return pgp::preview_key_file(file, mode);},
                mode, QFileInfo(path).fileName());
        }
    }

    void pasteCertificate(){
        QDialog dialog(this);
        dialog.setWindowTitle("Paste public certificate");
        dialog.resize(590, 360);
        auto* layout = new QVBoxLayout(&dialog);
        auto* text = new QPlainTextEdit(&dialog);
        text->setPlaceholderText("Paste an armored OpenPGP public certificate.");
        text->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
        layout->addWidget(text, 1);
        auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
        auto* preview = buttons->button(QDialogButtonBox::Ok);
        preview->setText("Preview");
        preview->setEnabled(false);
        connect(text, &QPlainTextEdit::textChanged, &dialog, [text, preview]{
            preview->setEnabled(!text->toPlainText().trimmed().isEmpty());
        });
        connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        layout->addWidget(buttons);
        if(dialog.exec()==QDialog::Accepted){
            previewImport([certificate = toRust(text->toPlainText())]{return pgp::preview_pasted_certificate(certificate);},
                ImportMode::Certificate, "Pasted OpenPGP data");
        }
    }

    template<typename Work>
    void previewImport(Work work, ImportMode mode, QString source){
        using Preview = rust::Box<pgp::ImportPreview>;
        runTask<std::shared_ptr<Preview>>([work = std::move(work)]{return std::make_shared<Preview>(work());},
            [this, mode, source = std::move(source)](auto plan){
                QDialog dialog(this);
                dialog.setWindowTitle("Preview import");
                dialog.resize(710, 440);
                auto* layout = new QVBoxLayout(&dialog);
                auto* origin = plainLabel(source, &dialog);
                origin->setWordWrap(true);
                layout->addWidget(origin);
                const auto explanation = pgp::import_summary(**plan);
                auto* details = readOnlyText(QString::fromUtf8(explanation.data(), static_cast<qsizetype>(explanation.size())), &dialog);
                details->setAccessibleName("OpenPGP import details");
                layout->addWidget(details, 1);
                if(mode!=ImportMode::SecretKey && pgp::includes_secret_keys(**plan)){
                    auto* note = plainLabel("This import saves only the public certificates from this data.", &dialog);
                    note->setWordWrap(true);
                    layout->addWidget(note);
                }
                const bool revokes = pgp::includes_revocations(**plan);
                if(revokes){
                    auto* note = plainLabel("Importing revocation data can mark a key as revoked in the shared Sequoia store.", &dialog);
                    note->setWordWrap(true);
                    layout->addWidget(note);
                }
                auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
                auto* confirm = buttons->button(QDialogButtonBox::Ok);
                confirm->setText(mode==ImportMode::Revocation ? "Import revocation" : "Import");
                buttons->button(QDialogButtonBox::Cancel)->setDefault(true);
                connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
                connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
                layout->addWidget(buttons);
                if(dialog.exec()!=QDialog::Accepted){
                    statusBar()->showMessage("Import cancelled.");
                    return;
                }
                const auto message = mode==ImportMode::Revocation ? "Revocation import complete."
                    : mode==ImportMode::SecretKey ? "Secret key import complete." : "Certificate import complete.";
                perform([plan = std::move(plan)]{pgp::import_reviewed_keys(**plan);}, message, true);
            });
    }

    void newKey(){
        struct ProfileChoice{
            QString label;
            KeyProfile profile;
            QString note = {};
        };
        const auto hybridNote = [](const QString& signing, const QString& encryption){
            return QString("<table cellspacing='0' cellpadding='0'>"
                "<tr><td width='83'><b>Signing</b></td><td>%1</td></tr>"
                "<tr><td><b>Encryption</b></td><td>%2</td></tr>"
                "</table><p style='margin-top: 6px; margin-bottom: 0'>"
                "Recipients need OpenPGP software with post-quantum support.</p>").arg(signing, encryption);
        };
        const std::vector<ProfileChoice> profiles{
            {"Curve25519 (recommended)", KeyProfile::Curve25519},
            {"NIST P-256", KeyProfile::NistP256},
            {"NIST P-521", KeyProfile::NistP521},
            {"RSA 4096", KeyProfile::Rsa4096},
            {"Post-quantum hybrid", KeyProfile::PostQuantumHybrid,
                hybridNote("ML-DSA-87 + Ed448", "ML-KEM-1024 + X448")},
            {"Post-quantum hybrid (compact)", KeyProfile::PostQuantumHybridCompact,
                hybridNote("ML-DSA-65 + Ed25519", "ML-KEM-768 + X25519")},
        };
        QStringList choices;
        QStringList notes;
        for(const auto& choice : profiles){
            choices.append(choice.label);
            notes.append(choice.note);
        }
        auto fields = askForm(this, "New personal key", "Generate", {}, {
            {"Name"}, {"Email address (optional)"}, {"Key type", {}, false, choices, notes},
            {QDateTime::currentDateTimeUtc().date().addYears(3), "Expiry date (UTC)"},
            {"Passphrase (optional)", {}, true}, {"Confirm passphrase", {}, true},
        }, [](QDialog* dialog, const QStringList& fields){
            if(fields[0].trimmed().isEmpty()){
                QMessageBox::warning(dialog, "Name required", "Enter a name for the key.");
                return false;
            }
            if(fields[4]!=fields[5]){
                QMessageBox::warning(dialog, "Passphrases do not match", "Enter the same passphrase in both fields.");
                return false;
            }
            if(!fields[4].isEmpty()){
                return true;
            }
            QMessageBox warning(QMessageBox::Warning, "Generate without a passphrase?",
                "Anyone who gets a copy of your private key could use it without a passphrase.",
                QMessageBox::Cancel, dialog);
            auto* generate = warning.addButton("Generate without passphrase", QMessageBox::DestructiveRole);
            warning.setDefaultButton(QMessageBox::Cancel);
            warning.exec();
            return warning.clickedButton()==generate;
        });
        if(!fields){
            return;
        }
        const auto selected = std::find_if(profiles.begin(), profiles.end(), [&fields](const auto& choice){
            return choice.label==(*fields)[2];
        });
        if(selected==profiles.end()){
            showError("Choose a supported key type.");
            return;
        }
        perform([name = toRust((*fields)[0]), email = toRust((*fields)[1]),
            profile = selected->profile, expiry = toRust((*fields)[3]),
            password = toRust((*fields)[4])]{
                pgp::generate_key(name, email, profile, expiry, password);
            }, "Personal key generated.", true);
    }

    void showDetails(bool personal){
        const auto key = selectedKey(personal);
        if(!key){
            return;
        }
        runTask<QString>([fingerprint = key->fingerprint]{return toQt(pgp::inspect_key(fingerprint));},
            [this, fingerprint = key->fingerprint](const QString& details){showKeyDetails(fingerprint, details);});
    }

    void showKeyDetails(const rust::String& fingerprint, const QString& details){
        QDialog dialog(this);
        dialog.setWindowTitle("Key details");
        dialog.resize(700, 460);
        auto* layout = new QVBoxLayout(&dialog);
        auto* tabs = new QTabWidget(&dialog);
        tabs->addTab(readOnlyText(details, tabs), "Overview");

        auto* page = new QWidget(tabs);
        auto* certificationLayout = new QVBoxLayout(page);
        auto* help = plainLabel("Trust paths show certifiers Sequoia can identify from your local store. "
            "Certification records also show fingerprints claimed by the signatures.", page);
        help->setWordWrap(true);
        certificationLayout->addWidget(help);
        auto* report = readOnlyText("Loading certifications…", page);
        certificationLayout->addWidget(report, 1);
        const int certificationsTab = tabs->addTab(page, "Certifications");
        connect(tabs, &QTabWidget::currentChanged, &dialog,
            [this, fingerprint, report = QPointer<QPlainTextEdit>(report), certificationsTab, requested = false](int current) mutable{
                if(current!=certificationsTab || requested){
                    return;
                }
                requested = true;
                runTask<QString>([fingerprint]{
                    try{
                        return toQt(pgp::inspect_certifications(fingerprint));
                    }catch(const std::exception& error){
                        return QString("Could not load certifications.\n\n") + QString::fromUtf8(error.what());
                    }
                }, [report](const QString& contents){
                    if(report){
                        report->setPlainText(contents);
                    }
                });
            });
        layout->addWidget(tabs, 1);
        auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close, &dialog);
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        layout->addWidget(buttons);
        dialog.exec();
    }

    void exportPublic(bool personal){
        const auto key = selectedKey(personal);
        if(!key){
            return;
        }
        auto output = chooseOutput("Save public certificate", toQt(key->fingerprint) + ".asc");
        if(output){
            perform([fingerprint = key->fingerprint, output = std::move(*output)]{
                pgp::export_certificate(fingerprint, output);
            }, "Public certificate saved.");
        }
    }

    void manageIdentities(const rust::String& fingerprint, const QString& notice = {}){
        runTask<rust::Vec<pgp::ManagedIdentity>>([fingerprint]{return pgp::personal_identities(fingerprint);},
            [this, fingerprint, notice](const auto& identities){
                if(!notice.isEmpty()){
                    statusBar()->showMessage(notice);
                }
                showIdentityManager(fingerprint, identities, notice);
            });
    }

    void showIdentityManager(const rust::String& fingerprint, const rust::Vec<pgp::ManagedIdentity>& identities,
        const QString& notice){
        QDialog dialog(this);
        dialog.setWindowTitle("Manage identities");
        dialog.resize(660, 345);
        auto* layout = new QVBoxLayout(&dialog);
        auto* key = plainLabel(toQt(fingerprint), &dialog);
        key->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
        key->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
        layout->addWidget(key);

        auto* list = new QTableWidget(&dialog);
        list->setAccessibleName("Personal key identities");
        list->setColumnCount(2);
        list->setHorizontalHeaderLabels({"Identity", "Status"});
        auto* header = list->horizontalHeader();
        header->setSectionResizeMode(0, QHeaderView::Stretch);
        header->setSectionResizeMode(1, QHeaderView::ResizeToContents);
        header->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
        header->setHighlightSections(false);
        list->verticalHeader()->hide();
        list->setSelectionBehavior(QAbstractItemView::SelectRows);
        list->setSelectionMode(QAbstractItemView::SingleSelection);
        list->setEditTriggers(QAbstractItemView::NoEditTriggers);
        list->setAlternatingRowColors(true);
        list->setShowGrid(false);
        int active = 0;
        for(const auto& identity : identities){
            const int row = list->rowCount();
            list->insertRow(row);
            const auto name = toQt(identity.name);
            auto* item = new QTableWidgetItem(name);
            item->setToolTip(name);
            list->setItem(row, 0, item);
            list->setItem(row, 1, new QTableWidgetItem(identity.revoked ? "Revoked" : "Active"));
            active += !identity.revoked;
        }
        layout->addWidget(list, 1);
        const auto feedback = notice.isEmpty() && identities.empty() ? QString("This key has no identities.") : notice;
        if(!feedback.isEmpty()){
            auto* note = plainLabel(feedback, &dialog);
            note->setWordWrap(true);
            layout->addWidget(note);
        }

        auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close, &dialog);
        auto* add = buttons->addButton("Add identity…", QDialogButtonBox::ActionRole);
        auto* revoke = buttons->addButton("Revoke identity…", QDialogButtonBox::ActionRole);
        revoke->setEnabled(false);
        connect(list->selectionModel(), &QItemSelectionModel::selectionChanged, &dialog, [&]{
            const auto selected = list->selectionModel()->selectedRows();
            revoke->setEnabled(!selected.isEmpty() && !identities[static_cast<std::size_t>(selected.first().row())].revoked);
        });

        std::function<KeyOperation(const rust::String&)> change;
        QString message;
        connect(add, &QPushButton::clicked, &dialog, [&]{
            const auto fields = askForm(&dialog, "Add identity", "Add identity",
                "Enter a name, an email address, or both.", {{"Name"}, {"Email address"}},
                [](QDialog* form, const QStringList& values){
                    if(values[0].trimmed().isEmpty() && values[1].trimmed().isEmpty()){
                        QMessageBox::warning(form, "Identity required", "Enter a name or email address.");
                        return false;
                    }
                    return true;
                });
            if(fields){
                change = [fingerprint, name = toRust((*fields)[0]), email = toRust((*fields)[1])](const rust::String& passphrase){
                    return pgp::add_identity(fingerprint, name, email, passphrase);
                };
                message = "Identity added. Export the public certificate to share the change.";
                dialog.accept();
            }
        });
        connect(revoke, &QPushButton::clicked, &dialog, [&]{
            const auto selected = list->selectionModel()->selectedRows();
            if(selected.isEmpty()){
                return;
            }
            const auto& identity = identities[static_cast<std::size_t>(selected.first().row())];
            if(identity.revoked){
                return;
            }
            QMessageBox confirm(QMessageBox::Warning, "Revoke identity", {}, QMessageBox::Cancel, &dialog);
            confirm.setTextFormat(Qt::PlainText);
            confirm.setText("Revoke this identity on the selected key?\n\n" + toQt(identity.name));
            if(active==1){
                confirm.setInformativeText("This is the key’s last active identity.");
            }
            auto* commit = confirm.addButton("Revoke identity", QMessageBox::DestructiveRole);
            confirm.setDefaultButton(QMessageBox::Cancel);
            confirm.exec();
            if(confirm.clickedButton()==commit){
                change = [fingerprint, name = identity.name](const rust::String& passphrase){
                    return pgp::revoke_identity(fingerprint, name, passphrase);
                };
                message = "Identity revoked. Export the public certificate to share the change.";
                dialog.accept();
            }
        });
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        layout->addWidget(buttons);
        if(dialog.exec()==QDialog::Accepted && change){
            tryUnlock(std::move(change), [this, fingerprint, message](const KeyOperation&){
                refresh([this, fingerprint, message]{manageIdentities(fingerprint, message);}, message);
            }, {}, true);
        }
    }

    void changePassphrase(){
        const auto key = selectedKey(true);
        if(!key){
            return;
        }
        runTask<bool>([fingerprint = key->fingerprint]{return pgp::passphrase_uses_pinentry(fingerprint);},
            [this, key = *key](bool pinentry){
                const auto fingerprint = toQt(key.fingerprint);
                const auto name = displayName(key);
                const auto identity = name + "\n" + fingerprint;
                QString newPassphrase;
                if(pinentry){
                    const auto proceed = askForm(this, "Change passphrase", "Continue",
                        identity + "\n\nFollow the Pinentry prompts to set the key’s new passphrase.", {});
                    if(!proceed){
                        return;
                    }
                }else{
                    const auto fields = askForm(this, "Change passphrase", "Change passphrase", identity,
                        {{"New passphrase", {}, true}, {"Confirm new passphrase", {}, true}},
                        [](QDialog* dialog, const QStringList& fields){
                            if(fields[0].isEmpty() || fields[0]!=fields[1]){
                                QMessageBox::warning(dialog, "Check the new passphrase",
                                    "Enter the same new passphrase in both fields.");
                                return false;
                            }
                            return true;
                        });
                    if(!fields){
                        return;
                    }
                    newPassphrase = fields->first();
                }
                performUnlockable([fingerprint = key.fingerprint, password = toRust(newPassphrase),
                    pinentry](const rust::String& current){
                    return pgp::change_passphrase(fingerprint, current, password, pinentry);
                }, "Key passphrase updated.");
            });
    }

    void backupKey(){
        const auto key = selectedKey(true);
        if(!key){
            return;
        }
        const auto fields = askForm(this, "Back up secret key", "Continue",
            "Choose a passphrase to protect the exported backup.",
            {{"Backup passphrase", {}, true}, {"Confirm backup passphrase", {}, true}});
        if(!fields){
            return;
        }
        if((*fields)[0].isEmpty() || (*fields)[0]!=(*fields)[1]){
            showError("Enter matching, nonempty backup passphrases.");
            return;
        }
        auto output = chooseOutput("Save secret-key backup", toQt(key->fingerprint) + "-secret-backup.asc");
        if(output){
            performUnlockable([fingerprint = key->fingerprint, password = toRust((*fields)[0]),
                output = std::move(*output)](const rust::String& passphrase){
                return pgp::backup_key(fingerprint, passphrase, password, output);
            }, "Passphrase-protected secret-key backup saved.");
        }
    }

    void changeExpiry(){
        const auto key = selectedKey(true);
        if(!key){
            return;
        }
        const auto today = QDateTime::currentDateTimeUtc().date();
        const auto currentExpiry = QDate::fromString(toQt(key->expires_on), Qt::ISODate);
        const auto initial = currentExpiry>=today ? currentExpiry : today.addYears(3);
        const auto current = currentExpiry.isValid() ? "Current expiry is " + currentExpiry.toString(ExpiryDateFormat) + "."
            : QString("This key has no expiry.");
        const auto identity = displayName(*key) + "\n" + toQt(key->fingerprint);
        const auto help = identity + "\n\n" + current + "\nThe key expires at the end of the selected day (UTC).";
        const auto fields = askForm(this, "Change expiry", "Update expiry", help,
            {{initial, "New expiry date", !currentExpiry.isValid()}});
        if(fields){
            performUnlockable([fingerprint = key->fingerprint, expiry = toRust((*fields)[0])](const rust::String& passphrase){
                return pgp::change_expiry(fingerprint, expiry, passphrase);
            }, "Expiry updated. Export the public certificate to share the change.", true);
        }
    }

    void revokeKey(){
        const auto key = selectedKey(true);
        if(!key){
            return;
        }
        const auto fingerprint = toQt(key->fingerprint);
        const auto fields = askForm(this, "Revoke personal key", "Revoke key",
            "Confirm the fingerprint to revoke this key in the shared store.\n\n" + fingerprint,
            {{"Full fingerprint"}, {"Reason", {}, false, {"retired", "superseded", "compromised"}},
             {"Explanation"}});
        if(!fields){
            return;
        }
        if((*fields)[0].trimmed().compare(fingerprint, Qt::CaseInsensitive)!=0){
            showError("The confirmation fingerprint does not match.");
            return;
        }
        performUnlockable([fingerprint = key->fingerprint, reason = toRust((*fields)[1]),
            message = toRust((*fields)[2])](const rust::String& passphrase){
            return pgp::revoke_key(fingerprint, reason, message, passphrase);
        }, "Key revoked. Export the public certificate to share the revocation.", true);
    }

    void deleteKey(bool personal){
        const auto key = selectedKey(personal);
        if(!key){
            return;
        }
        if(personal && !key->revoked){
            statusBar()->showMessage("Revoke this personal key before deleting it.");
            return;
        }
        const QString title = personal ? "Delete personal key" : "Delete contact certificate";
        const QString question = personal
            ? "Permanently delete the private key and public certificate from the shared Sequoia stores?"
            : "Permanently delete this public certificate from the shared Sequoia certificate store?";
        QMessageBox confirmation(QMessageBox::Warning, title,
            question + "\n\n" + displayName(*key) + "\n" + toQt(key->fingerprint), QMessageBox::Cancel, this);
        confirmation.setTextFormat(Qt::PlainText);
        if(personal){
            confirmation.setInformativeText("You may lose access to older messages encrypted to this key.");
        }
        auto* erase = confirmation.addButton("Delete permanently", QMessageBox::DestructiveRole);
        confirmation.setDefaultButton(QMessageBox::Cancel);
        confirmation.exec();
        if(confirmation.clickedButton()!=erase){
            return;
        }
        perform([fingerprint = key->fingerprint, personal]{pgp::delete_key(fingerprint, personal);},
            personal ? "Personal key permanently deleted." : "Contact certificate permanently deleted.", true);
    }

    void saveRecovery(){
        const auto key = selectedKey(true);
        if(!key || QMessageBox::question(this, "Save emergency revocation file",
            "Anyone with this file can revoke the key. Save it somewhere private.",
            QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel)!=QMessageBox::Yes){
            return;
        }
        auto output = chooseOutput("Save emergency revocation file", toQt(key->fingerprint) + "-revocation.pgp");
        if(output){
            perform([fingerprint = key->fingerprint, output = std::move(*output)]{
                pgp::save_recovery_revocation(fingerprint, output);
            }, "Emergency revocation file saved.");
        }
    }

    void verifyIdentity(bool personal){
        const auto key = selectedKey(personal);
        if(!key){
            return;
        }
        if(key->identities.empty()){
            showError("This certificate has no listed user identity.");
            return;
        }
        QDialog dialog(this);
        dialog.setWindowTitle(personal ? "Verify personal identity" : "Verify contact identity");
        dialog.setMinimumWidth(520);
        auto* layout = new QVBoxLayout(&dialog);
        auto* instruction = plainLabel(personal
            ? "Compare the full fingerprint with your original key and confirm the selected identity belongs to you."
            : "Compare the full fingerprint with your contact through a trusted channel.", &dialog);
        instruction->setWordWrap(true);
        layout->addWidget(instruction);
        auto* fingerprint = plainLabel(toQt(key->fingerprint), &dialog);
        fingerprint->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
        fingerprint->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
        layout->addWidget(fingerprint);

        auto* picker = new QComboBox(&dialog);
        for(const auto& identity : key->identities){
            picker->addItem(toQt(identity.name));
        }
        auto* form = new QFormLayout;
        form->addRow("Identity to verify", picker);
        layout->addLayout(form);
        auto* checked = new QCheckBox("I compared the fingerprint and confirmed this identity.", &dialog);
        layout->addWidget(checked);
        connect(picker, &QComboBox::currentIndexChanged, checked, [checked]{checked->setChecked(false);});

        auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
        auto* confirm = buttons->button(QDialogButtonBox::Ok);
        confirm->setText("Confirm identity");
        confirm->setEnabled(false);
        connect(checked, &QCheckBox::toggled, confirm, &QPushButton::setEnabled);
        connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        layout->addWidget(buttons);
        if(dialog.exec()==QDialog::Accepted){
            perform([fingerprint = key->fingerprint, identity = toRust(picker->currentText())]{
                pgp::link_identity(fingerprint, identity);
            }, "Identity authenticated in Sequoia.", true);
        }
    }

    void undoIdentityVerification(){
        const auto key = selectedKey(false);
        if(!key){
            return;
        }
        runTask<rust::Vec<rust::String>>([fingerprint = key->fingerprint]{
            return pgp::verified_locally(fingerprint);
        }, [this, fingerprint = key->fingerprint](const auto& identities){
            if(identities.empty()){
                statusBar()->showMessage("This contact has no local verification to undo.");
                return;
            }
            QStringList options;
            for(const auto& identity : identities){
                options.append(toQt(identity));
            }
            const auto fields = askForm(this, "Undo identity verification", "Undo verification",
                "Choose the local verification to remove.\n\n" + toQt(fingerprint),
                {{"Identity", {}, false, options}});
            if(fields){
                runTask<bool>([fingerprint, identity = toRust(fields->first())]{
                    return pgp::retract_contact_identity(fingerprint, identity);
                }, [this](bool authenticated){
                    refresh({}, authenticated
                        ? "Local verification removed. Sequoia still authenticates this identity through another trust path."
                        : "Local identity verification removed.");
                }, true);
            }
        });
    }

    std::optional<EncryptionOptions> chooseEncryption(EncryptionMode mode){
        const bool requireSignature = mode==EncryptionMode::RequireSignature;
        const auto canChooseSigner = [](const KeyEntry& key){
            return key.personal && key.encryption_block.empty();
        };
        if(requireSignature && std::none_of(keys_.begin(), keys_.end(), canChooseSigner)){
            showError("Generate or import an active personal key to encrypt and sign.");
            return std::nullopt;
        }
        if(keys_.empty()){
            showError("Import a certificate in Contacts or generate a personal key first.");
            return std::nullopt;
        }
        QDialog dialog(this);
        dialog.setWindowTitle(requireSignature ? "Encrypt and sign" : "Choose recipients");
        dialog.resize(630, 480);
        auto* layout = new QVBoxLayout(&dialog);
        auto* search = new QLineEdit(&dialog);
        search->setPlaceholderText("Search name, email, or fingerprint");
        search->setAccessibleName("Search recipients");
        search->setClearButtonEnabled(true);
        layout->addWidget(search);
        auto* scroller = new QScrollArea(&dialog);
        auto* list = new QWidget(scroller);
        auto* choices = new QVBoxLayout(list);
        std::vector<std::pair<QCheckBox*, Recipient>> recipients;
        struct SearchRow{
            QCheckBox* control;
            QString identities;
            QString fingerprint;
        };
        std::vector<SearchRow> rows;
        auto* signer = new QComboBox(&dialog);
        if(!requireSignature){
            signer->addItem("Do not sign", QString());
        }
        for(const auto& key : keys_){
            auto identity = std::find_if(key.identities.begin(), key.identities.end(),
                [](const pgp::Identity& item){return item.authenticated;});
            if(identity==key.identities.end()){
                identity = key.identities.begin();
            }
            auto name = displayName(key);
            QString block = toQt(key.encryption_block);
            if(identity!=key.identities.end()){
                name = toQt(identity->name);
                if(block.isEmpty() && !identity->authenticated){
                    block = key.personal ? "Verify identity in My Keys" : "Verify identity in Contacts";
                }
            }else if(block.isEmpty()){
                block = "No user identity";
            }
            const auto fingerprint = toQt(key.fingerprint);
            auto label = name.replace("&", "&&") + "  ·  " + fingerprint.right(16);
            if(!block.isEmpty()){
                label += "  —  " + block;
            }
            auto* line = new QCheckBox(label, list);
            line->setToolTip(fingerprint);
            choices->addWidget(line);
            line->setEnabled(block.isEmpty());
            if(block.isEmpty()){
                recipients.emplace_back(line, Recipient{key.fingerprint, identity->name});
            }
            QStringList identities{displayName(key)};
            for(const auto& userId : key.identities){
                identities.append(toQt(userId.name));
            }
            rows.push_back({line, identities.join('\n'), fingerprint});
            if(canChooseSigner(key)){
                signer->addItem(displayName(key) + "  ·  " + fingerprint.right(16), fingerprint);
            }
        }
        auto* noMatches = plainLabel("No matching recipients.", list);
        noMatches->hide();
        choices->addWidget(noMatches);
        choices->addStretch();
        scroller->setWidget(list);
        scroller->setWidgetResizable(true);
        layout->addWidget(scroller, 1);
        auto* selection = plainLabel({}, &dialog);
        layout->addWidget(selection);

        auto* signing = new QFormLayout;
        signing->addRow("Signing key", signer);
        signer->setEnabled(signer->count()>1);
        if(requireSignature && signer->count()>1){
            signer->setPlaceholderText("Choose a signing key");
            signer->setCurrentIndex(-1);
        }
        layout->addLayout(signing);

        auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
        auto* encrypt = buttons->button(QDialogButtonBox::Ok);
        const auto updateSelection = [encrypt, selection, signer, requireSignature, &recipients]{
            int selected = 0;
            int hidden = 0;
            for(const auto& [check, recipient] : recipients){
                if(check->isChecked()){
                    ++selected;
                    hidden += check->isHidden();
                }
            }
            selection->setText(hidden>0 ? QString("%1 selected · %2 hidden by search").arg(selected).arg(hidden)
                : QString("%1 selected").arg(selected));
            const bool hasSigner = !signer->currentData().toString().isEmpty();
            encrypt->setText(requireSignature || hasSigner ? "Encrypt and sign" : "Encrypt");
            encrypt->setEnabled(selected>0 && (!requireSignature || hasSigner));
        };
        for(const auto& recipient : recipients){
            connect(recipient.first, &QCheckBox::toggled, &dialog, updateSelection);
        }
        connect(signer, &QComboBox::currentIndexChanged, &dialog, updateSelection);
        connect(search, &QLineEdit::textChanged, &dialog, [&, updateSelection](const QString& query){
            const auto term = query.trimmed();
            auto fingerprint = query.simplified();
            fingerprint.remove(' ');
            bool anyVisible = false;
            for(const auto& row : rows){
                const bool matches = row.identities.contains(term, Qt::CaseInsensitive)
                    || row.fingerprint.contains(fingerprint, Qt::CaseInsensitive);
                row.control->setVisible(matches);
                anyVisible = anyVisible || matches;
            }
            noMatches->setVisible(!anyVisible);
            updateSelection();
        });
        updateSelection();
        connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        layout->addWidget(buttons);
        if(dialog.exec()!=QDialog::Accepted){
            return std::nullopt;
        }
        EncryptionOptions selected;
        for(const auto& [check, recipient] : recipients){
            if(check->isChecked()){
                selected.recipients.push_back(recipient);
            }
        }
        selected.signer = toRust(signer->currentData().toString());
        return selected;
    }

    std::optional<KeyEntry> chooseSigningKey(){
        QStringList choices;
        std::vector<const KeyEntry*> keys;
        for(const auto& key : keys_){
            if(key.personal){
                choices << displayName(key) + "  ·  " + toQt(key.fingerprint);
                keys.push_back(&key);
            }
        }
        if(keys.empty()){
            showError("Generate or import a personal key first.");
            return std::nullopt;
        }
        QDialog dialog(this);
        dialog.setWindowTitle("Choose the signing key");
        auto* layout = new QVBoxLayout(&dialog);
        auto* picker = new QComboBox(&dialog);
        picker->addItems(choices);
        layout->addWidget(picker);
        auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
        auto* proceed = buttons->button(QDialogButtonBox::Ok);
        proceed->setText("Continue");
        connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        layout->addWidget(buttons);
        if(dialog.exec()!=QDialog::Accepted){
            return std::nullopt;
        }
        return *keys.at(static_cast<std::size_t>(picker->currentIndex()));
    }

    void encryptText(EncryptionMode mode){
        const auto plaintext = notes_->toPlainText();
        if(plaintext.isEmpty()){
            statusBar()->showMessage("Type or paste text into the notepad first.");
            return;
        }
        auto options = chooseEncryption(mode);
        if(options){
            const auto message = options->signer.empty() ? "Encrypted text is ready to copy." : "Signed and encrypted text is ready to copy.";
            tryUnlock([text = toRust(plaintext), options = std::move(*options)](const rust::String& passphrase){
                return pgp::encrypt_text(text, rust::Slice<const Recipient>(options.recipients),
                    options.signer, passphrase);
            }, [this, message](const KeyOperation& result){
                notes_->setPlainText(toQt(result.text));
                statusBar()->showMessage(message);
            });
        }
    }

    void decryptText(){
        const auto ciphertext = notes_->toPlainText();
        if(ciphertext.isEmpty()){
            statusBar()->showMessage("Paste an armored OpenPGP message first.");
            return;
        }
        tryUnlock([text = toRust(ciphertext)](const rust::String& passphrase){
            return pgp::decrypt_text(text, passphrase);
        }, [this](const KeyOperation& result){
            notes_->setPlainText(toQt(result.text));
            reportDecryption("Text decrypted", result);
        }, decryptionPrompt("Message in Notepad"));
    }

    void encryptFile(EncryptionMode mode){
        const auto file = QFileDialog::getOpenFileName(this, mode==EncryptionMode::RequireSignature
            ? "Choose a file to encrypt and sign" : "Choose a file to encrypt");
        if(file.isEmpty()){
            return;
        }
        auto options = chooseEncryption(mode);
        if(!options){
            return;
        }
        auto output = chooseOutput("Save encrypted file", QFileInfo(file).fileName() + ".pgp", file);
        if(output){
            const auto message = options->signer.empty() ? "File encrypted." : "File signed and encrypted.";
            performUnlockable([file = toRust(file), options = std::move(*options),
                output = std::move(*output)](const rust::String& passphrase){
                return pgp::encrypt_file(file, rust::Slice<const Recipient>(options.recipients),
                    options.signer, passphrase, output);
            }, message);
        }
    }

    void decryptFile(){
        const auto file = QFileDialog::getOpenFileName(this, "Choose an encrypted file", {},
            "OpenPGP files (*.pgp *.gpg *.asc *.PGP *.GPG *.ASC);;All files (*)");
        if(file.isEmpty()){
            return;
        }
        const QFileInfo input(file);
        const auto suffix = input.suffix().toLower();
        const bool encryptedExtension = suffix=="pgp" || suffix=="gpg" || suffix=="asc";
        const auto base = input.completeBaseName();
        const auto name = encryptedExtension && !base.isEmpty() ? base : input.fileName() + ".decrypted";
        auto output = chooseOutput("Save decrypted file", input.absoluteDir().filePath(name), file);
        if(!output){
            return;
        }
        const auto destination = toQt(output->path);
        tryUnlock([file = toRust(file), output = std::move(*output)](const rust::String& passphrase){
            return pgp::decrypt_file(file, passphrase, output);
        }, [this, destination](const KeyOperation& result){
            reportDecryption("File decrypted", result, destination);
        }, decryptionPrompt(input.fileName()));
    }

    template<typename Work, typename Complete>
    void tryUnlock(Work work, Complete complete, UnlockPrompt prompt = {}, bool refreshOnError = false){
        runTask<KeyOperation>([work]{return work(rust::String());},
            [this, work, complete, prompt, refreshOnError](const KeyOperation& result){
            if(!result.needs_passphrase){
                complete(result);
                return;
            }
            const auto password = askForm(this, prompt.title, prompt.action, prompt.help,
                {{"Passphrase", {}, true}}, [](QDialog* dialog, const QStringList& fields){
                    if(fields.first().isEmpty()){
                        QMessageBox::warning(dialog, "Passphrase required", "Enter the passphrase to continue.");
                        return false;
                    }
                    return true;
                });
            if(password){
                runTask<KeyOperation>([work, passphrase = toRust(password->first())]{
                    return work(passphrase);
                }, complete, refreshOnError, prompt.onError);
            }else{
                statusBar()->showMessage("Operation cancelled.");
            }
        }, refreshOnError, prompt.onError);
    }

    UnlockPrompt decryptionPrompt(const QString& source){
        return {"Unlock to decrypt", "Decrypt", source
            + "\n\nEnter the passphrase for the encrypted message or its private key.",
            [this](const QString& error){
                statusBar()->showMessage("Decryption failed.");
                const auto summary = error.section('\n', 0, 0);
                const auto details = error.mid(summary.size()).trimmed();
                showReport(QMessageBox::Warning, "Decryption failed", summary, details);
            }};
    }

    void reportDecryption(const QString& title, const KeyOperation& result, const QString& destination = {}){
        const auto message = title + ".";
        const auto summary = toQt(result.signature_summary);
        const auto details = toQt(result.signature_details);
        if(destination.isEmpty() && details.isEmpty()){
            statusBar()->showMessage(message + " " + summary);
            return;
        }
        statusBar()->showMessage(message);
        const auto resultText = destination.isEmpty() ? summary : "Saved to\n" + destination + "\n\n" + summary;
        showReport(QMessageBox::Information, title, resultText, details);
    }

    void showReport(QMessageBox::Icon icon, const QString& title, const QString& text, const QString& details){
        QMessageBox dialog(icon, title, {}, QMessageBox::Close, this);
        dialog.setTextFormat(Qt::PlainText);
        dialog.setText(text);
        dialog.setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
        if(!details.isEmpty()){
            dialog.setDetailedText(details);
        }
        dialog.exec();
    }

    void signFile(){
        const auto file = QFileDialog::getOpenFileName(this, "Choose a file to sign");
        if(file.isEmpty()){
            return;
        }
        const auto signer = chooseSigningKey();
        if(!signer){
            return;
        }
        auto output = chooseOutput("Save detached signature", QFileInfo(file).fileName() + ".sig", file);
        if(!output){
            return;
        }
        performUnlockable([file = toRust(file), fingerprint = signer->fingerprint,
            output = std::move(*output)](const rust::String& passphrase){
            return pgp::sign_file(file, fingerprint, passphrase, output);
        }, "Detached signature saved.");
    }

    void verifyFile(){
        const auto file = QFileDialog::getOpenFileName(this, "Choose the signed file");
        if(file.isEmpty()){
            return;
        }
        const auto signature = QFileDialog::getOpenFileName(this, "Choose the detached signature");
        if(signature.isEmpty()){
            return;
        }
        runTask<pgp::FileVerification>([file = toRust(file), signature = toRust(signature)]{
            return pgp::verify_signature(file, signature);
        }, [this](const pgp::FileVerification& result){
            const auto summary = toQt(result.summary);
            statusBar()->showMessage(summary.section('\n', 0, 0));
            showReport(result.fully_verified ? QMessageBox::Information : QMessageBox::Warning,
                "File signature", summary, toQt(result.details));
        });
    }

    QTabWidget* tabs_ = nullptr;
    ToolbarButton* refreshButton_ = nullptr;
    KeyTab personal_;
    KeyTab contacts_;
    QPlainTextEdit* notes_ = nullptr;
    // Keep the original settings path so existing window and column layouts carry over.
    QSettings settings_{"PGP Tool", "pgp-tool"};
    rust::Vec<KeyEntry> keys_;
};

}

int pgp::runDesktop(){
    int argc = 1;
    char name[] = "sigil";
    char* argv[] = {name, nullptr};
    QApplication app(argc, argv);
    app.setApplicationName(AppName);
    app.setApplicationVersion(toQt(pgp::sigil_version()));
    app.setApplicationDisplayName(AppName);
    app.setDesktopFileName("org.pgptool.Sigil");
    const auto iconData = pgp::sigil_icon();
    QPixmap icon;
    icon.loadFromData(iconData.data(), static_cast<uint>(iconData.size()), "PNG");
    app.setWindowIcon(QIcon(icon));
    app.setStyle("Fusion");
    Desktop window;
    window.show();
    window.refresh();
    return app.exec();
}
