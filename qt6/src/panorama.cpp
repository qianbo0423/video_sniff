#include "panorama.h"
#include <QComboBox>
#include <QFileDialog>
#include <QJsonDocument>
#include <QJsonArray>
#include <QJsonObject>
#include <QMessageBox>
#include <QApplication>
#include <type_traits>
#include <QElapsedTimer>
#include <QHostAddress>
#include <QLabel>
#include <QMatrix4x4>
#include <QMouseEvent>
#include <QOpenGLWidget>
#include <QOpenGLContext>
#include <QPainter>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>
#include <algorithm>
#include <cmath>
#include <memory>

namespace panorama {
namespace {
QString t(const char *key) { return QCoreApplication::translate("Panorama", key); }

struct Asset {
    QString ip, name, vendor, model, type, category, mac;
    int role=0; // 1 gateway, 2 local, 3 switch
    QString brand() const {
        if (vendor=="未知" || vendor.compare("unknown",Qt::CaseInsensitive)==0) return {};
        for (const auto *key:{"Hikvision","Dahua","TP-Link","Intel","Apple","UGREEN","vivo","Gaoshengda"})
            if (vendor.contains(key,Qt::CaseInsensitive)) return key;
        if (vendor.startsWith("ASUSTek",Qt::CaseInsensitive)) return "ASUS";
        if (vendor.startsWith("GIGA-BYTE",Qt::CaseInsensitive)) return "Gigabyte";
        return vendor;
    }
    QString shape() const {
        const auto kind=(category+" "+type).toLower();
        if (category=="cam" && kind.contains("nvr") && kind.contains("/")) return "摄像机或录像机";
        if (kind.contains("nvr") || kind.contains("录像机")) return "NVR";
        if (kind.contains("半球")) return "半球机";
        if (kind.contains("球机") || kind.contains("ptz")) return "球机";
        if (kind.contains("鱼眼") || kind.contains("全景") || kind.contains("fisheye")) return "全景摄像头";
        if (kind.contains("dome")) return "半球机";
        if (kind.contains("枪机") || kind.contains("bullet")) return "枪机";
        if (category=="cam" || category=="camera" || kind.contains("摄像头") || kind.contains("ip camera")) return "摄像头";
        return {};
    }
};

struct Node {
    Asset asset;
    QString codec;
    int packets=0;
    QString caption() const {
        QString name=asset.name;
        if (name.isEmpty()) name=(asset.brand()+" "+asset.model).simplified();
        if (name.isEmpty() && !asset.shape().isEmpty()) name=t(asset.shape().toUtf8().constData());
        return name.isEmpty()?ip:name+" · "+ip;
    }
    QString ip, mac;
    QStringList protocols;
    quint64 sent=0, received=0;
    int last=-1, video=-1, control=-1;
    bool candidate() const { return asset.shape().isEmpty() && video>=0 && control>=0; }
    bool camera() const { return candidate() || (!asset.shape().isEmpty() && asset.shape()!="NVR"); }
};
struct Link {
    quint64 bytes=0;
    bool media=false;
    int last=-1;
};

struct Graph {
    static constexpr int limit=256;
    QVector<Node> nodes;
    QHash<QString,int> ids;
    QHash<QPair<int,int>,Link> links;
    int cursor=0, selected=-1;
    bool capped=false;
    int endpoint(const QString &ip)
    {
        if (ip.isEmpty()) return -1;
        const auto found=ids.constFind(ip);
        if (found!=ids.cend()) return found.value();
        const QHostAddress address(ip);
        if (address.isNull() || address.isMulticast() || address.isBroadcast()
            || address==QHostAddress::AnyIPv4 || address==QHostAddress::AnyIPv6) return -1;
        if (nodes.size()>=limit) { capped=true; return -1; }
        const int id=nodes.size();
        ids.insert(ip,id);
        auto &node=nodes.emplaceBack();
        node.ip=ip;
        return id;
    }
    void append(const PacketRecord &p)
    {
        const int row=cursor++;
        const int a=endpoint(p.srcIp), b=endpoint(p.dstIp);
        const auto bytes=qMax(0,p.len);
        auto update=[&](int id,bool sending) {
            if (id<0) return;
            auto &n=nodes[id];
            if (n.last!=row) ++n.packets;
            n.last=row;
            (sending?n.sent:n.received)+=bytes;
            const auto mac=sending?p.srcMac:p.dstMac;
            if (!mac.isEmpty() && mac!="-") n.mac=mac;
            if (!p.proto.isEmpty() && !n.protocols.contains(p.proto)) n.protocols<<p.proto;
        };
        update(a,true);
        update(b,false);
        if (a>=0) {
            auto &n=nodes[a];
            const auto codec=p.rtp.codec.toUpper().remove('.');
            if (p.rtp.valid && (codec=="H264" || codec=="H265" || codec=="HEVC" || codec=="PS" || p.rtp.pt==33))
            {
                n.video=row;
                n.codec=p.rtp.codec;
            }
            if (p.proto=="ONVIF" || (p.proto=="RTSP" && (p.srcPort==554 || p.srcPort==8554)))
                n.control=row;
        }
        if (a<0 || b<0 || a==b) return;
        auto &edge=links[{a,b}];
        edge.bytes+=bytes;
        edge.media |= p.rtp.valid;
        edge.last=row;
    }
};

struct Scene {
    Graph graph;
    QVector<Asset> inventory;
    void rebuild() {
        graph={};
        points.clear();
        order.clear();
        for (const auto &asset: inventory) {
            const int id=graph.endpoint(asset.ip);
            if (id>=0) graph.nodes[id].asset=asset;
        }
    }
    float yaw=22, pitch=36, zoom=1;
    QPoint pan, start, last;
    QVector<QPointF> points;
    QVector<int> order;
    QElapsedTimer clock;
    std::function<void(int)> select;
    Scene() { clock.start(); }
    QString subnet;
    bool layered=false;
    QVector<QRectF> cards;
    void home() { cards.clear(); yaw=layered?0:22; pitch=layered?60:36; zoom=1; pan={}; }

    void paint(QPainter &p, QSize size)
    {
        const int count=graph.nodes.size();
        const float radius=std::max(4.f,1.85f*std::sqrt(float(count)));
        const float scale=layered?zoom:zoom*qMin(size.width(),size.height())/(2.55f*radius);
        const QPointF center(size.width()/2.,size.height()/2.);
        QRadialGradient sky(center,size.width()*.7);
        sky.setColorAt(0,QColor("#12344c"));
        sky.setColorAt(1,QColor("#07111f"));
        p.fillRect(QRect(QPoint(),size),sky);
        p.setRenderHint(QPainter::Antialiasing);
        QMatrix4x4 view;
        view.rotate(pitch,1,0,0);
        view.rotate(yaw,0,1,0);
        auto project=[&](QVector3D v) {
            const auto q=view.map(v);
            const float k=layered?scale:scale/(1-q.z()/(radius*4));
            return center+pan+QPointF(q.x()*k,-q.y()*k);
        };
        const int extent=int(radius)+2;
        p.setPen(QColor("#204359"));
        if (!layered) for (int i=-extent;i<=extent;++i) {
            float x=i, e=extent;
            p.drawLine(project({x,0,-e}),project({x,0,e}));
            p.drawLine(project({-e,0,x}),project({e,0,x}));
        }
        QVector<QVector3D> world;
        points.clear();
        order.clear();
        cards.clear();
        QVector<QColor> colors(count);
        if (layered && count) {
            const QStringList titles={t("交换机"),t("视频设备"),t("计算机"),t("存储与录像"),t("打印机"),t("其他设备"),t("仅抓包")};
            const QColor palette[]={"#5ce4db","#ffba65","#73bfff","#bea2ff","#82dfac","#a6bbd0","#80a5c8"};
            QVector<QVector<int>> groups(titles.size());
            QVector<int> roots;
            int lanes=0, rows=1;
            for (int i=0;i<count;++i) {
                const auto &n=graph.nodes[i];
                const auto &a=n.asset;
                if (a.role==1 || a.role==2) { roots<<i; continue; }
                int g=a.ip.isEmpty()?6:a.role==3 || a.category=="switch"?0:n.camera()?1:
                    a.category=="pc"?2:a.category=="nas" || a.shape()=="NVR"?3:a.category=="printer"?4:5;
                groups[g]<<i;
            }
            for (const auto &group:groups) {
                lanes+=(group.size()+15)/16;
                rows=qMax(rows,qMin(16,int(group.size())));
            }
            const double width=size.width()-20, col=width/qMax(1,lanes);
            const bool captureOnly=inventory.isEmpty();
            const bool split=std::any_of(groups.cbegin(),groups.cend(),[](const auto &g){return g.size()>16;});
            const double head=(captureOnly?20:roots.isEmpty()?42:104)+(split?32:0);
            const double titleY=head-(split?32:0);
            const double step=qMin(69.,(size.height()-head-32)/rows);
            world.resize(count);
            cards.resize(count);
            auto plane=[&](double x,double y) {
                return QVector3D(x-center.x(),0,(y-center.y())/.8660254);
            };
            auto line=[&](double x,double y,double u,double v,QColor c) {
                p.setPen(QPen(c,1.3,Qt::DashLine));
                p.drawLine(project(plane(x,y)),project(plane(u,v)));
            };
            auto label=[&](QPointF pos,double w,QString text,QColor c,bool active) {
                QRectF r(pos.x()-w/2,pos.y()-12,w,24);
                p.setBrush(active?QColor("#21516a"):QColor("#10283c"));
                p.setPen(QPen(active?Qt::white:c.darker(155),active?2:1));
                p.drawRoundedRect(r,6,6);
                p.setPen(c);
                p.drawText(r,Qt::AlignCenter,p.fontMetrics().elidedText(text,Qt::ElideMiddle,qMax(0,int(w)-6)));
                return r;
            };
            const double mid=center.x();
            QColor trunk("#68bdc9");
            for (int j=0;j<roots.size();++j) {
                int i=roots[j];
                double x=mid+(j-(roots.size()-1)*.5)*qMin(width*.5,320.);
                line(x,25,x,titleY-34,trunk);
                line(x,titleY-34,mid,titleY-34,trunk);
                world[i]=plane(x-85,28);
                colors[i]=trunk;
                cards[i]=label(project(plane(x,25)),178,
                    (graph.nodes[i].asset.role==1?t("网关"):t("本机"))+"  "+graph.nodes[i].ip,trunk,i==graph.selected);
            }
            if (lanes && !captureOnly) line(10+col*.5,titleY-34,10+width-col*.5,titleY-34,trunk);

            int lane=0;
            for (int g=0;g<groups.size();++g) {
                const auto &group=groups[g];
                if (group.isEmpty()) continue;
                const int columns=(group.size()+15)/16;
                const double centerX=10+col*(lane+columns*.5);
                const QColor c=palette[g];
                if (!captureOnly) line(centerX,titleY-34,centerX,titleY,c);
                const QString title=captureOnly?t("抓包中的端点 · 共 %1 个").arg(count)
                    :titles[g]+"  "+QString::number(group.size());
                label(project(plane(centerX,titleY)),columns*col*zoom-16,title,c,group.contains(graph.selected));
                for (int j=0;j<group.size();j+=16,++lane) {
                    const double x=10+col*lane, cx=x+col*.5;
                    const int length=qMin(16,int(group.size())-j);
                    if (columns>1) {
                        const QString range=t("序号 %1–%2").arg(j+1).arg(j+length);
                        label(project(plane(cx,head)),col*zoom-16,range,c,false);
                    }
                    if (!captureOnly) line(x+12,columns>1?head+12:titleY+12,x+12,head+20+step*(length-.5),c);
                    for (int k=0;k<length;++k) {
                        int i=group[j+k];
                        double y=head+20+step*(k+.5);
                        if (!captureOnly) line(x+12,y,x+22,y,i==graph.selected?QColor(Qt::white):c);
                        world[i]=plane(x+26,y+4);
                        colors[i]=c;
                        const auto &n=graph.nodes[i];
                        const QString brand=n.asset.brand();
                        const QString title=brand.isEmpty()?n.asset.name:
                            n.asset.name.isEmpty()?brand:brand+" · "+n.asset.name;
                        const auto pos=project(plane(cx+17,y));
                        const double w=col*zoom-44;
                        if (!title.isEmpty() && step*zoom>=28 && w>52) {
                            const double h=qMin(42.,step*zoom-3);
                            QRectF r(pos.x()-w/2,pos.y()-h/2,w,h);
                            cards[i]=r;
                            QLinearGradient surface(r.topLeft(),r.bottomLeft());
                            surface.setColorAt(0,i==graph.selected?c.darker(180):QColor("#1b394e"));
                            surface.setColorAt(1,QColor("#0b1c30"));
                            p.setBrush(surface);
                            p.setPen(QPen(i==graph.selected?Qt::white:c.darker(170),1));
                            p.drawRoundedRect(r,6,6);
                            p.save();
                            auto font=p.font();
                            font.setPixelSize(qMin(14,int(h*.4)));
                            font.setBold(true);
                            p.setFont(font);
                            p.setPen(c);
                            p.drawText(r.adjusted(3,0,-3,-h/2),Qt::AlignCenter,
                                       p.fontMetrics().elidedText(title,Qt::ElideRight,int(w)-6));
                            font.setBold(false);
                            p.setFont(font);
                            p.setPen(QColor("#deecfb"));
                            p.drawText(r.adjusted(3,h/2,-3,0),Qt::AlignCenter,
                                       p.fontMetrics().elidedText(n.ip,Qt::ElideMiddle,int(w)-6));
                            p.restore();
                        } else if (step*zoom>=25 || i==graph.selected)
                            cards[i]=label(pos,w,n.ip,c,i==graph.selected);
                    }
                }
            }
            if (!roots.isEmpty()) label(project(plane(mid,titleY-34)),176,subnet.isEmpty()?t("逻辑分组"):subnet,trunk,false);
            for (int i=0;i<count;++i) { points<<project(world[i]); order<<i; }
        } else for (int i=0;i<count;++i) {
            const float angle=i*2.399963f, r=1.75f*std::sqrt(float(i));
            QVector3D v(r*std::cos(angle),0,r*std::sin(angle));
            world<<v;
            points<<project(v);
            order<<i;
        }
        std::sort(order.begin(),order.end(),[&](int a,int b){
            return view.map(world[a]).z()<view.map(world[b]).z();
        });
        const int chosen=graph.selected;
        const auto elapsed=clock.elapsed();
        for (auto it=graph.links.cbegin();it!=graph.links.cend();++it) {
            const auto [a,b]=it.key();
            const bool focus=a==chosen || b==chosen;
            if (layered && !focus) continue;
            if (!focus && graph.links.size()>600 && graph.cursor-it->last>600) continue;
            QColor color(it->media?"#35ebbb":"#52b8ff");
            color.setAlpha(focus?200:chosen>=0?30:95);
            p.setPen(QPen(color,1+qMin(3.,std::log10(1.+it->bytes)*.35)));
            const auto from=points[a], to=points[b];
            p.drawLine(from,to);
            if (focus || chosen<0) {
                color.setAlpha(225);
                p.setBrush(color);
                p.setPen(Qt::NoPen);
                p.drawEllipse(from+(to-from)*(((elapsed+137*a)%2600)/2600.),2.6,2.6);
            }
        }
        QVector<QPair<int,QRect>> tags;
        for (int i:order) {
            const auto &node=graph.nodes[i];
            const auto pos=points[i];
            const auto tint=layered?colors[i]:QColor(node.camera()?"#ffba65":node.video>=0?"#35ebbb":"#61baff");
            const float unit=layered?10.f:qBound(5.f,scale*.32f,23.f)/scale;
            if (chosen==i) {
                p.setPen(QPen(QColor("#ffffff"),2));
                p.setBrush(Qt::NoBrush);
                p.drawEllipse(pos,unit*scale*1.8,unit*scale*1.8);
            }
            QMatrix4x4 model;
            if (layered) {
                model.rotate(-24,1,0,0);
                model.rotate(-32,0,1,0);
                const double r=unit*scale;
                p.setPen(Qt::NoPen);
                p.setBrush(QColor(0,0,0,115));
                p.drawEllipse(pos+QPointF(1,2),r*1.24,r*.63);
            }
            const auto localView=view*model;
            // Project the visible faces of each device in camera depth order.
            auto box=[&](QVector3D offset,QVector3D half,QColor color) {
                QVector<QPointF> corners;
                for (int j=0;j<8;++j)
                    corners<<project(world[i]+unit*model.mapVector(offset+QVector3D((j&1)?half.x():-half.x(),
                        (j&2)?half.y():-half.y(),(j&4)?half.z():-half.z())));
                for (int axis=0;axis<3;++axis) {
                    QVector3D normal;
                    normal[axis]=1;
                    const int k=localView.mapVector(normal).z()>0 ? (1<<axis):0;
                    const int u=1<<((axis+1)%3), v=1<<((axis+2)%3);
                    p.setPen(QPen(color.lighter(125),.7));
                    QLinearGradient face(corners[k],corners[k|u|v]);
                    const int shade=axis==1?100:axis==0?175:130;
                    face.setColorAt(0,color.lighter(135).darker(shade));
                    face.setColorAt(1,color.darker(shade+35));
                    p.setBrush(face);
                    p.drawPolygon(QPolygonF{corners[k],corners[k|u],corners[k|u|v],corners[k|v]});
                }
            };
            box({0,.12f,0},{.82f,.12f,.66f},tint.darker(165));
            const auto shape=node.asset.shape();
            if (shape=="NVR" || node.asset.category=="nas" || node.asset.role==1 || node.asset.role==3) {
                box({0,.5f,0},{1,.28f,.68f},tint);
                box({0,.53f,.69f},{.82f,.08f,.04f},QColor("#366389"));
            } else if (shape=="半球机" || shape=="球机" || shape=="全景摄像头") {
                const auto c=project(world[i]+model.mapVector(QVector3D(0,unit*.81f,0)));
                const double r=unit*scale*(shape=="球机"?.83:.7);
                QRadialGradient lens(c-QPointF(r*.28,r*.3),r*1.25);
                lens.setColorAt(0,QColor("#f5faff"));
                lens.setColorAt(.48,tint);
                lens.setColorAt(1,QColor("#5e4635"));
                p.setBrush(lens);
                p.drawEllipse(c,r,shape=="全景摄像头"?r*.48:r);
                p.setBrush(QColor("#132942"));
                p.drawEllipse(c,r*.37,r*.37);
                if (shape=="球机") box({0,1.6f,0},{.7f,.13f,.54f},tint);
            } else if (node.camera()) {
                box({0,.49f,0},{.14f,.3f,.14f},tint);
                box({0,1,0},{.95f,.34f,.42f},tint);
                box({.98f,1,0},{.14f,.23f,.24f},QColor("#7b91a7"));
                box({1.13f,1,0},{.04f,.17f,.18f},QColor("#13304b"));
            } else if (node.asset.category=="pc") {
                box({0,.48f,0},{.13f,.32f,.12f},tint);
                box({0,1.03f,0},{.98f,.61f,.09f},tint);
                box({0,1.03f,.1f},{.86f,.5f,.02f},QColor("#145785"));
            } else box({0,.71f,0},{.62f,.48f,.45f},tint);
            if (!layered && (count<=24 || chosen==i || (node.camera() && count<60))) {
                const auto rect=p.fontMetrics().boundingRect(p.fontMetrics().elidedText(node.caption(),Qt::ElideMiddle,215)).adjusted(-5,-3,5,3);
                QRect tag=rect;
                tag.moveCenter(pos.toPoint()+QPoint(0,int(unit*scale)+13));
                if (i==chosen) tag.moveLeft(int(pos.x()+unit*scale*2));
                tags.append({i,tag});
            }
        }
        QVector<QRect> occupied;
        for (const auto &pt:points) occupied.append(QRect(pt.toPoint()-QPoint(16,26),QSize(32,30)));
        for (const auto &[id,initial]:tags) {
            auto tag=initial;
            for (int attempt=0;attempt<4;++attempt) {
                if (std::none_of(occupied.cbegin(),occupied.cend(),[&](const QRect &r){return tag.intersects(r);})) break;
                tag.translate(0,tag.height()+2);
            }
            occupied.append(tag);
            p.fillRect(tag,QColor("#e6071525"));
            p.setPen(id==chosen?QColor("#ffffff"):QColor("#8cceff"));
            p.drawText(tag,Qt::AlignCenter,p.fontMetrics().elidedText(graph.nodes[id].caption(),Qt::ElideMiddle,215));
        }
        if (!count) {
            p.setPen(Qt::white);
            p.drawText(QRect(QPoint(),size),Qt::AlignCenter,t("启动抓包或打开 PCAP 文件以查看通信关系"));
        }
    }
};

template<class Base> class Canvas final : public Base {
    std::shared_ptr<Scene> owner;
    Scene &s;
public:
    explicit Canvas(std::shared_ptr<Scene> scene):owner(scene),s(*scene) { this->setMinimumSize(420,320); }
    void paintGL() { QPainter painter(this); s.paint(painter,this->size()); }
    void paintEvent(QPaintEvent *event) override {
        if constexpr (std::is_same_v<Base,QOpenGLWidget>) Base::paintEvent(event);
        else paintGL();
    }
    void mousePressEvent(QMouseEvent *e) override { s.start=s.last=e->pos(); }
    void mouseMoveEvent(QMouseEvent *e) override {
        const auto delta=e->pos()-s.last;
        s.last=e->pos();
        if (e->buttons()&Qt::RightButton) s.pan+=delta;
        else { s.yaw+=delta.x()*.45f; s.pitch=qBound(12.f,s.pitch+delta.y()*.35f,82.f); }
        this->update();
    }
    void mouseReleaseEvent(QMouseEvent *e) override {
        if (e->button()!=Qt::LeftButton || (e->pos()-s.start).manhattanLength()>5) return;
        int hit=-1;
        double best=34;
        for (int i:s.order) {
            if (i>=s.graph.nodes.size()) continue;
            if (i<s.cards.size() && s.cards[i].contains(e->position())) { hit=i; break; }
            double d=QLineF(s.points[i],e->position()).length();
            if (d<=best) { best=d; hit=i; }
        }
        s.select(hit);
    }
    void wheelEvent(QWheelEvent *e) override {
        s.zoom=qBound(.35f,s.zoom*float(std::pow(1.15,e->angleDelta().y()/120.)),5.f);
        this->update();
    }
};
}

Window *showWindow(const QVector<PacketRecord> &records, std::function<void(int)> locate)
{
    auto *w=new Window;
    w->setObjectName("panorama");
    w->setStyleSheet(R"(
        #panorama {background:#0b1829;}
        #panorama QLabel {color:#bad0e4;}
        #panorama QLabel#heading {color:#56e4ca;font-weight:bold;font-size:19px;}
        #panorama QPushButton {background:#18465c;color:white;padding:8px;border-radius:5px;}
        #panorama QPushButton:hover {background:#176e78;}
        #panorama QPushButton:disabled {color:#8496aa;background:#182c40;}
        #panorama QComboBox {background:#162e46;color:#ffffff;padding:7px;}
    )");
    auto scene=std::make_shared<Scene>();
    auto *layout=new QVBoxLayout(w);
    auto *top=new QHBoxLayout;
    auto *heading=new QLabel;
    heading->setObjectName("heading");
    auto *counts=new QLabel;
    auto *home=new QPushButton;
    top->addWidget(heading);
    top->addSpacing(16);
    counts->setWordWrap(true);
    top->addWidget(counts,2);
    auto *load=new QPushButton;
    auto *clear=new QPushButton;
    auto *mode=new QPushButton;
    top->addWidget(mode);
    top->addWidget(load);
    top->addWidget(clear);
    top->addWidget(home);
    layout->addLayout(top);
    auto *body=new QHBoxLayout;
    layout->addLayout(body,1);
    QOpenGLContext probe;
    const bool gpu=QGuiApplication::platformName()!="offscreen" && probe.create();
    QWidget *canvas=gpu ? static_cast<QWidget*>(new Canvas<QOpenGLWidget>(scene))
                        : static_cast<QWidget*>(new Canvas<QWidget>(scene));
    if (gpu) {
        auto *gl=static_cast<QOpenGLWidget*>(canvas);
        auto format=gl->format();
        format.setSamples(4);
        gl->setFormat(format);
    }
    body->addWidget(canvas,1);
    auto *side=new QVBoxLayout;
    body->addLayout(side);
    auto *devices=new QComboBox;
    devices->setFixedWidth(285);
    side->addWidget(devices);
    auto *detail=new QLabel;
    detail->setWordWrap(true);
    detail->setFixedWidth(285);
    detail->setTextFormat(Qt::PlainText);
    detail->setTextInteractionFlags(Qt::TextSelectableByMouse);
    side->addWidget(detail);
    auto *evidence=new QPushButton;
    auto *packet=new QPushButton;
    side->addWidget(evidence);
    side->addWidget(packet);
    side->addStretch();
    auto *legend=new QLabel;
    legend->setWordWrap(true);
    legend->setFixedWidth(285);
    side->addWidget(legend);
    legend->setSizePolicy(QSizePolicy::Preferred,QSizePolicy::Minimum);
    auto *help=new QLabel;
    layout->addWidget(help);
    auto info=[=] {
        const auto &g=scene->graph;
        const bool valid=g.selected>=0 && g.selected<g.nodes.size();
        packet->setEnabled(valid && g.nodes[g.selected].last>=0);
        evidence->setEnabled(valid && g.nodes[g.selected].video>=0);
        if (!valid) {
            detail->setText(!scene->inventory.isEmpty()?t("选择设备查看清单信息和关联报文。"):t("选择节点查看通信信息。图中仅展示抓包可见的 IP，包括远端地址。连线表示通信关系，不代表物理布线。"));
            return;
        }
        const auto &n=g.nodes[g.selected];
        const auto kind=n.candidate()?t("疑似摄像头或视频服务器"):n.video>=0?t("视频发送端"):t("通信端点");
        QString text=kind+"\n\n"+n.ip+"\n"+t("链路 MAC")+"  "+n.mac+"\n\n"+
            t("发送 / 接收（字节）")+"\n"+QString::number(n.sent)+" / "+QString::number(n.received)+
            "\n\n"+n.protocols.join("  ");
        if (n.candidate()) text+="\n\n"+t("依据：同一 IP 发出视频 RTP，并出现 ONVIF 或 RTSP 服务端线索。请核实设备类型。");
        if (!n.asset.ip.isEmpty()) {
            const auto &a=n.asset;
            QStringList lines{t("资产清单（按 IP 关联）"),a.name,(a.vendor+" "+a.model).simplified()};
            const auto shape=a.shape();
            lines<<(shape.isEmpty()?(a.type+" "+a.category).simplified():t(shape.toUtf8().constData()));
            if (!a.mac.isEmpty()) lines<<"MAC  "+a.mac;
            lines.removeAll(QString());
            text=lines.join("\n")+"\n\n"+text;
            if (!a.mac.isEmpty() && !n.mac.isEmpty() && a.mac.compare(n.mac,Qt::CaseInsensitive))
                text+="\n"+t("链路 MAC 与清单不符，请核对网关或地址变化。");
        }
        text+="\n"+t("关联报文 %1").arg(n.packets)+"  "+n.codec;
        detail->setText(text);
    };
    scene->select=[devices](int i){ devices->setCurrentIndex(i+1); };
    QObject::connect(devices,&QComboBox::currentIndexChanged,w,[=](int index){
        scene->graph.selected=index-1;
        info();
        canvas->update();
    });
    QObject::connect(home,&QPushButton::clicked,w,[=]{ scene->home(); devices->setCurrentIndex(0); canvas->update(); });
    auto jump=[=](bool media) {
        const auto &g=scene->graph;
        if (g.selected<0 || g.selected>=g.nodes.size()) return;
        const auto &n=g.nodes[g.selected];
        locate(media?n.video:n.last);
    };
    QObject::connect(packet,&QPushButton::clicked,w,[=]{jump(false);});
    QObject::connect(evidence,&QPushButton::clicked,w,[=]{jump(true);});
    auto refresh=[=,&records] {
        auto &g=scene->graph;
        QElapsedTimer budget;
        budget.start();
        while (g.cursor<records.size() && budget.elapsed()<6) g.append(records.at(g.cursor));
        int candidates=0;
        for (int i=0;i<g.nodes.size();++i) {
            const auto &node=g.nodes[i];
            candidates+=node.camera();
            const auto name=(node.camera()?"◆  ":node.video>=0?"▶  ":"")+node.caption();
            if (devices->count()<=i+1) devices->addItem(name);
            else if (devices->itemText(i+1)!=name) devices->setItemText(i+1,name);
        }
        counts->setText(t("端点 %1   ·   单向连接 %2   ·   摄像头及候选 %3   ·   已分析 %4 / %5")
            .arg(g.nodes.size()).arg(g.links.size()).arg(candidates).arg(g.cursor).arg(records.size())
            +(g.capped?t("（仅前 256 个端点）"):QString()));
        info();
        canvas->update();
    };
    QObject::connect(mode,&QPushButton::clicked,w,[=]{
        scene->layered=!scene->layered;
        scene->home();
        w->retranslate();
    });
    w->retranslate=[=] {
        w->setWindowTitle(t("网络全景"));
        heading->setText("3D   /   "+t("网络全景"));
        load->setText(t("导入资产"));
        clear->setText(t("移除清单"));
        clear->setEnabled(!scene->inventory.isEmpty());
        home->setText(t("重置视角"));
        packet->setText(t("定位最新报文"));
        evidence->setText(t("定位视频报文"));
        mode->setText(scene->layered?t("通信视图"):t("分层拓扑"));
        if (scene->layered && scene->inventory.isEmpty())
            legend->setText(t("每个 IP 只列一次。各列按出现顺序排列，包含远端地址。选择端点查看实际通信。"));
        else if (scene->layered) legend->setText(t("虚线表示逻辑分组，不代表物理接线。选择设备查看实际通信，蓝色为普通通信，绿色为 RTP。"));
        else legend->setText(t("蓝色 · 普通通信\n绿色 · RTP 通信\n橙色 · 摄像头及候选\n\n粒子表示方向，线宽表示累计流量。繁忙时仅绘制最近通信和选中节点的连线。"));
        help->setText(t("左键旋转   ·   右键平移   ·   滚轮缩放   ·   单击选择端点")+(gpu?"   /   OpenGL":t("   /   软件绘制")));
        if (!devices->count()) devices->addItem(t("全部端点"));
        else devices->setItemText(0,t("全部端点"));
        refresh();
    };
    w->resetCapture=[=] {
        scene->rebuild();
        scene->order.clear();
        scene->points.clear();
        devices->clear();
        scene->home();
        w->retranslate();
    };
    w->focusIp=[=](const QString &ip) {
        auto &g=scene->graph;
        int id=g.endpoint(QHostAddress(ip).toString());
        if (id<0) {
            QMessageBox::information(w,t("网络全景"),t("此地址无法显示或已达到节点上限。"));
            return;
        }
        refresh();
        scene->home();
        devices->setCurrentIndex(id+1);
        canvas->update();
    };
    w->importAssets=[=](const QByteArray &bytes) {
        if (bytes.size()>8*1024*1024) return false;
        const auto doc=QJsonDocument::fromJson(bytes);
        const auto hosts=doc.isArray()?doc.array():doc.object().value("hosts").toArray();
        QVector<Asset> assets;
        Graph check;
        QJsonArray entries;
        const auto root=doc.object();
        entries.append(root.value("gateway"));
        entries.append(root.value("self"));
        for (const auto &sw:root.value("switches").toArray()) entries.append(sw);
        const int boundary=entries.size();
        for (const auto &host:hosts) entries.append(host);
        for (int idx=0;idx<entries.size();++idx) {
            const auto item=entries.at(idx);
            const auto obj=item.toObject();
            auto field=[&](const char *key){return obj.value(key).toString().simplified().left(96);};
            const auto ip=QHostAddress(field("ip")).toString();
            if (check.ids.contains(ip)) {
                auto &prior=assets[check.ids.value(ip)];
                if (prior.name.isEmpty()) prior.name=field("name").isEmpty()?field("hostname"):field("name");
                if (prior.vendor.isEmpty()) prior.vendor=field("vendor");
                if (prior.mac.isEmpty()) prior.mac=field("mac");
                if (prior.model.isEmpty()) prior.model=field("model");
                if (prior.type.isEmpty()) prior.type=field("type");
                if (prior.category.isEmpty()) prior.category=field("category").toLower();
                continue;
            }
            if (check.endpoint(ip)<0) {
                if (check.capped) return false;
                continue;
            }
            QString name=field("name");
            if (name.isEmpty()) name=field("hostname");
            assets.append({ip,name,field("vendor"),field("model"),field("type"),field("category").toLower(),field("mac"),idx<2?idx+1:idx<boundary?3:0});
        }
        if (assets.isEmpty()) return false;
        scene->layered=true;
        scene->subnet=root.value("subnet").toString().left(64);
        scene->inventory=std::move(assets);
        w->resetCapture();
        return true;
    };
    QObject::connect(load,&QPushButton::clicked,w,[=]{
        const auto path=QFileDialog::getOpenFileName(w,t("导入资产"),{},"JSON (*.json)");
        if (path.isEmpty()) return;
        QFile file(path);
        if (!file.open(QIODevice::ReadOnly) || !w->importAssets(file.read(8*1024*1024+1)))
            QMessageBox::warning(w,t("导入资产"),t("请提供含有效 IP 的 hosts 清单，最多 256 个地址、8 MB。"));
    });
    QObject::connect(clear,&QPushButton::clicked,w,[=]{
        scene->inventory.clear();
        scene->layered=false;
        scene->subnet.clear();
        w->resetCapture();
    });
    auto *timer=new QTimer(w);
    QObject::connect(timer,&QTimer::timeout,w,[=,&records] {
        if (w->isMinimized()) return;
        if (scene->graph.cursor<records.size()) refresh();
        else if (!scene->graph.links.isEmpty()) canvas->update();
    });
    timer->start(50);
    w->retranslate();
    WorkspaceWindow::focusWindow(w);
    return w;
}
}
