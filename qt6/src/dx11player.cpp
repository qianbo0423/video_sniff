#include <QCoreApplication>
#include "dx11player.h"

#include <QCloseEvent>
#include <QColor>
#include <QElapsedTimer>
#include <QEvent>
#include <QHBoxLayout>
#include <QLabel>
#include <QPalette>
#include <QPushButton>
#include <QSlider>
#include <QSizePolicy>
#include <QShowEvent>
#include <QTimer>
#include <QVBoxLayout>

#include <atomic>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <utility>

#ifdef Q_OS_WIN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <d3d10.h>
#include <d3d11.h>
#include <d3dcompiler.h>
#include <dxgi1_2.h>
#include <mfapi.h>
#include <mferror.h>
#include <mfidl.h>
#include <mfobjects.h>
#include <mftransform.h>
#include <wmcodecdsp.h>
#include <wrl/client.h>
#endif

namespace media {

namespace {

#ifdef Q_OS_WIN

using Microsoft::WRL::ComPtr;

// Microsoft H.264 decoder MFT (CLSID_CMSH264DecoderMFT).
const GUID kClsidH264DecoderMft = {
    0x62ce7e72, 0x4c71, 0x4d20, {0xb1, 0x5d, 0x45, 0x28, 0x31, 0xa8, 0x7d, 0x9d}
};

QString hrHex(HRESULT hr)
{
    return QStringLiteral("0x%1").arg(quint32(hr), 8, 16, QLatin1Char('0'));
}

QString formatTime(qint64 ms)
{
    if (ms < 0)
        ms = 0;
    const qint64 totalSeconds = ms / 1000;
    const qint64 hours = totalSeconds / 3600;
    const qint64 minutes = (totalSeconds / 60) % 60;
    const qint64 seconds = totalSeconds % 60;
    if (hours > 0) {
        return QStringLiteral("%1:%2:%3")
            .arg(hours)
            .arg(minutes, 2, 10, QLatin1Char('0'))
            .arg(seconds, 2, 10, QLatin1Char('0'));
    }
    return QStringLiteral("%1:%2")
        .arg(minutes, 2, 10, QLatin1Char('0'))
        .arg(seconds, 2, 10, QLatin1Char('0'));
}

struct DecodedFrame {
    std::shared_ptr<struct PooledTexture> lease;
    ComPtr<ID3D11Texture2D> texture;
    UINT subresource = 0;
    int width = 0;
    int height = 0;
    qint64 ptsMs = 0;
};

// Pool of shader-readable NV12 textures that receive a copy of each decoded
// picture. The Media Foundation decoder's own samples/textures belong to its
// internal surface pool, so frames kept for presentation are copied and the
// decoder sample is released immediately after decoding.
struct FrameTexturePool;

struct PooledTexture {
    ComPtr<ID3D11Texture2D> texture;
    std::shared_ptr<FrameTexturePool> pool;
    ~PooledTexture();
};

struct FrameTexturePool : std::enable_shared_from_this<FrameTexturePool> {
    std::mutex mtx;
    ID3D11Device *device = nullptr;
    UINT width = 0;
    UINT height = 0;
    DXGI_FORMAT format = DXGI_FORMAT_UNKNOWN;
    std::vector<ComPtr<ID3D11Texture2D>> freeList;

    std::shared_ptr<PooledTexture> acquire(ID3D11Device *dev, UINT w, UINT h,
                                           DXGI_FORMAT fmt, QString *error)
    {
        ComPtr<ID3D11Texture2D> tex;
        {
            std::lock_guard<std::mutex> lock(mtx);
            device = dev;
            if (w != width || h != height || fmt != format) {
                width = w;
                height = h;
                format = fmt;
                freeList.clear();
            }
            if (!freeList.empty()) {
                tex = std::move(freeList.back());
                freeList.pop_back();
            }
        }
        if (!tex) {
            D3D11_TEXTURE2D_DESC desc = {};
            desc.Width = w;
            desc.Height = h;
            desc.MipLevels = 1;
            desc.ArraySize = 1;
            desc.Format = fmt;
            desc.SampleDesc.Count = 1;
            desc.Usage = D3D11_USAGE_DEFAULT;
            desc.BindFlags = D3D11_BIND_SHADER_RESOURCE;
            HRESULT hr = dev->CreateTexture2D(&desc, nullptr, &tex);
            if (FAILED(hr) || !tex) {
                if (error)
                    *error = QCoreApplication::translate("Sniff", "创建 NV12 视频帧纹理失败（%1）").arg(hrHex(hr));
                return nullptr;
            }
        }
        auto lease = std::make_shared<PooledTexture>();
        lease->texture = tex;
        lease->pool = shared_from_this();
        return lease;
    }

    void recycle(ComPtr<ID3D11Texture2D> tex)
    {
        if (!tex)
            return;
        D3D11_TEXTURE2D_DESC td = {};
        tex->GetDesc(&td);
        std::lock_guard<std::mutex> lock(mtx);
        if (td.Width == width && td.Height == height && td.Format == format
            && freeList.size() < 12) {
            freeList.push_back(std::move(tex));
        }
    }
};

PooledTexture::~PooledTexture()
{
    if (pool && texture)
        pool->recycle(std::move(texture));
}

struct SharedPlayback {
    std::mutex mtx;
    std::condition_variable cv;
    std::deque<DecodedFrame> queue;
    size_t maxQueue = 8;
    bool stop = false;
    bool eof = false;
    QString error;
    std::shared_ptr<void> decoderHolder; // keeps the MFT/allocator alive until all samples are released
};

// ---------------------------------------------------------------------------
// Media Foundation decoding into D3D11 textures.
// ---------------------------------------------------------------------------

class MfVideoDecoder
{
public:
    using Sink = std::function<bool(DecodedFrame &&)>;

    ~MfVideoDecoder() { close(); }

    bool init(ID3D11Device *device, bool h265, const QByteArray &seqHeader,
              int width, int height, int frameDurationMs, QString *error)
    {
        m_h265 = h265;
        m_width = width;
        m_height = height;
        m_device = device;
        device->GetImmediateContext(&m_context);
        if (!m_context) {
            *error = QCoreApplication::translate("Sniff", "获取 DX11 立即上下文失败");
            return false;
        }
        m_framePool = std::make_shared<FrameTexturePool>();

        HRESULT hr = MFCreateDXGIDeviceManager(&m_resetToken, &m_devMgr);
        if (FAILED(hr)) {
            *error = QCoreApplication::translate("Sniff", "MFCreateDXGIDeviceManager 失败（%1）").arg(hrHex(hr));
            return false;
        }
        hr = m_devMgr->ResetDevice(device, m_resetToken);
        if (FAILED(hr)) {
            *error = QCoreApplication::translate("Sniff", "DX11 设备管理器初始化失败（%1）").arg(hrHex(hr));
            return false;
        }

        if (!createTransform(error))
            return false;

        // Enable DX11 hardware decoding inside the decoder MFT.
        hr = m_mft->ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER,
                                   reinterpret_cast<ULONG_PTR>(m_devMgr.Get()));
        if (FAILED(hr)) {
            *error = QCoreApplication::translate("Sniff", "解码器不支持 DX11 设备管理器（%1）").arg(hrHex(hr));
            return false;
        }

        if (!configureMediaTypes(seqHeader, frameDurationMs, error))
            return false;

        hr = MFCreateVideoSampleAllocatorEx(IID_PPV_ARGS(&m_alloc));
        if (FAILED(hr)) {
            *error = QCoreApplication::translate("Sniff", "MFCreateVideoSampleAllocatorEx 失败（%1）").arg(hrHex(hr));
            return false;
        }
        hr = m_alloc->SetDirectXManager(m_devMgr.Get());
        if (FAILED(hr)) {
            *error = QCoreApplication::translate("Sniff", "采样分配器绑定 DX11 设备失败（%1）").arg(hrHex(hr));
            return false;
        }
        hr = m_alloc->InitializeSampleAllocator(16, m_outType.Get());
        if (FAILED(hr)) {
            *error = QCoreApplication::translate("Sniff", "DX11 视频采样分配器初始化失败（%1）").arg(hrHex(hr));
            return false;
        }

        m_mft->ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
        m_mft->ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);
        return true;
    }

    int width() const { return m_width; }
    int height() const { return m_height; }

    // Returns false only on a real decoder error. Sets `cancelled` when the
    // sink asked to stop (dialog closed / seek).
    bool decode(const QByteArray &au, qint64 ptsMs, int frameDurationMs,
                const Sink &sink, QString *error, bool *cancelled)
    {
        if (cancelled)
            *cancelled = false;
        if (!m_mft || au.isEmpty())
            return true;

        ComPtr<IMFMediaBuffer> buffer;
        HRESULT hr = MFCreateMemoryBuffer(UINT32(au.size()), &buffer);
        if (FAILED(hr)) {
            *error = QCoreApplication::translate("Sniff", "创建解码输入缓冲失败（%1）").arg(hrHex(hr));
            return false;
        }
        BYTE *dst = nullptr;
        hr = buffer->Lock(&dst, nullptr, nullptr);
        if (FAILED(hr)) {
            *error = QCoreApplication::translate("Sniff", "锁定解码输入缓冲失败（%1）").arg(hrHex(hr));
            return false;
        }
        std::memcpy(dst, au.constData(), size_t(au.size()));
        buffer->Unlock();
        buffer->SetCurrentLength(UINT32(au.size()));

        ComPtr<IMFSample> sample;
        hr = MFCreateSample(&sample);
        if (FAILED(hr)) {
            *error = QCoreApplication::translate("Sniff", "创建解码输入采样失败（%1）").arg(hrHex(hr));
            return false;
        }
        sample->AddBuffer(buffer.Get());
        buffer.Reset();
        sample->SetSampleTime(LONGLONG(ptsMs) * 10000LL);
        sample->SetSampleDuration(LONGLONG(frameDurationMs) * 10000LL);

        hr = m_mft->ProcessInput(0, sample.Get(), 0);
        if (hr == MF_E_NOTACCEPTING) {
            if (!drain(sink, error, cancelled))
                return false;
            if (cancelled && *cancelled)
                return true;
            hr = m_mft->ProcessInput(0, sample.Get(), 0);
        }
        if (FAILED(hr)) {
            *error = QCoreApplication::translate("Sniff", "H.264/H.265 解码输入失败（%1）").arg(hrHex(hr));
            return false;
        }
        return drain(sink, error, cancelled);
    }

    bool finish(const Sink &sink, QString *error, bool *cancelled)
    {
        if (cancelled)
            *cancelled = false;
        if (!m_mft)
            return true;
        m_mft->ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
        return drain(sink, error, cancelled);
    }

    void close()
    {
        if (m_alloc) {
            m_alloc->UninitializeSampleAllocator();
            m_alloc.Reset();
        }
        m_mft.Reset();
        m_devMgr.Reset();
        m_outType.Reset();
        m_context.Reset();
        m_framePool.reset();
        m_device.Reset();
        m_resetToken = 0;
    }

private:
    bool createTransform(QString *error)
    {
        if (!m_h265) {
            HRESULT hr = CoCreateInstance(kClsidH264DecoderMft, nullptr,
                                          CLSCTX_INPROC_SERVER,
                                          IID_PPV_ARGS(&m_mft));
            if (FAILED(hr)) {
                *error = QCoreApplication::translate("Sniff", "无法创建系统 H.264 解码器（%1）").arg(hrHex(hr));
                return false;
            }
            return true;
        }

        MFT_REGISTER_TYPE_INFO inInfo = {MFMediaType_Video, MFVideoFormat_HEVC};
        IMFActivate **acts = nullptr;
        UINT32 count = 0;
        HRESULT hr = MFTEnumEx(MFT_CATEGORY_VIDEO_DECODER, MFT_ENUM_FLAG_ALL,
                               &inInfo, nullptr, &acts, &count);
        if (FAILED(hr) || count == 0) {
            *error = QCoreApplication::translate("Sniff", "系统未安装 H.265/HEVC 解码器（可安装系统 HEVC 视频扩展）");
            if (acts)
                CoTaskMemFree(acts);
            return false;
        }
        QString lastError;
        for (UINT32 i = 0; i < count && !m_mft; ++i) {
            ComPtr<IMFTransform> candidate;
            hr = acts[i]->ActivateObject(IID_IMFTransform,
                                         reinterpret_cast<void **>(candidate.GetAddressOf()));
            if (FAILED(hr) || !candidate)
                continue;
            ComPtr<IMFAttributes> attrs;
            candidate->GetAttributes(&attrs);
            if (attrs) {
                UINT32 isAsync = 0;
                if (SUCCEEDED(attrs->GetUINT32(MF_TRANSFORM_ASYNC, &isAsync)) && isAsync)
                    attrs->SetUINT32(MF_TRANSFORM_ASYNC_UNLOCK, TRUE);
            }
            // Try setting the D3D manager now so unsupported candidates can be skipped.
            HRESULT mhr = candidate->ProcessMessage(
                MFT_MESSAGE_SET_D3D_MANAGER, reinterpret_cast<ULONG_PTR>(m_devMgr.Get()));
            if (FAILED(mhr)) {
                lastError = QCoreApplication::translate("Sniff", "HEVC 解码器不支持 DX11（%1）").arg(hrHex(mhr));
                continue;
            }
            m_mft = candidate;
        }
        if (acts)
            CoTaskMemFree(acts);
        if (!m_mft) {
            *error = lastError.isEmpty()
                         ? QCoreApplication::translate("Sniff", "无法创建 H.265/HEVC 解码器")
                         : lastError;
            return false;
        }
        return true;
    }

    bool configureMediaTypes(const QByteArray &seqHeader, int frameDurationMs,
                             QString *error)
    {
        auto makeInputType = [&]() {
            ComPtr<IMFMediaType> type;
            if (FAILED(MFCreateMediaType(&type)))
                return type;
            type->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
            type->SetGUID(MF_MT_SUBTYPE, m_h265 ? MFVideoFormat_HEVC : MFVideoFormat_H264);
            if (m_width > 0 && m_height > 0)
                MFSetAttributeSize(type.Get(), MF_MT_FRAME_SIZE, UINT32(m_width), UINT32(m_height));
            int fps = frameDurationMs > 0 ? qBound(1, qRound(1000.0 / frameDurationMs), 120) : 30;
            MFSetAttributeRatio(type.Get(), MF_MT_FRAME_RATE, UINT32(fps), 1);
            MFSetAttributeRatio(type.Get(), MF_MT_PIXEL_ASPECT_RATIO, 1, 1);
            type->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
            if (!seqHeader.isEmpty()) {
                type->SetBlob(MF_MT_MPEG_SEQUENCE_HEADER,
                              reinterpret_cast<const UINT8 *>(seqHeader.constData()),
                              UINT32(seqHeader.size()));
            }
            return type;
        };

        HRESULT hr = E_FAIL;
        {
            ComPtr<IMFMediaType> inType = makeInputType();
            if (inType)
                hr = m_mft->SetInputType(0, inType.Get(), 0);
        }
        if (FAILED(hr)) {
            // Retry with a minimal input type (some MFTs derive size from SPS).
            ComPtr<IMFMediaType> inType;
            if (SUCCEEDED(MFCreateMediaType(&inType))) {
                inType->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
                inType->SetGUID(MF_MT_SUBTYPE, m_h265 ? MFVideoFormat_HEVC : MFVideoFormat_H264);
                if (!seqHeader.isEmpty()) {
                    inType->SetBlob(MF_MT_MPEG_SEQUENCE_HEADER,
                                    reinterpret_cast<const UINT8 *>(seqHeader.constData()),
                                    UINT32(seqHeader.size()));
                }
                hr = m_mft->SetInputType(0, inType.Get(), 0);
            }
        }
        if (FAILED(hr)) {
            *error = QCoreApplication::translate("Sniff", "设置视频解码输入格式失败（%1）").arg(hrHex(hr));
            return false;
        }

        auto pickNv12 = [&](ComPtr<IMFMediaType> *chosen) -> bool {
            for (DWORD i = 0; i < 64; ++i) {
                ComPtr<IMFMediaType> avail;
                if (FAILED(m_mft->GetOutputAvailableType(0, i, &avail)))
                    break;
                GUID sub = {};
                if (SUCCEEDED(avail->GetGUID(MF_MT_SUBTYPE, &sub))
                    && IsEqualGUID(sub, MFVideoFormat_NV12)) {
                    *chosen = avail;
                    return true;
                }
            }
            return false;
        };

        ComPtr<IMFMediaType> outType;
        if (SUCCEEDED(MFCreateMediaType(&outType))) {
            outType->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
            outType->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_NV12);
            if (m_width > 0 && m_height > 0)
                MFSetAttributeSize(outType.Get(), MF_MT_FRAME_SIZE, UINT32(m_width), UINT32(m_height));
            int fps = frameDurationMs > 0 ? qBound(1, qRound(1000.0 / frameDurationMs), 120) : 30;
            MFSetAttributeRatio(outType.Get(), MF_MT_FRAME_RATE, UINT32(fps), 1);
            MFSetAttributeRatio(outType.Get(), MF_MT_PIXEL_ASPECT_RATIO, 1, 1);
            outType->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
            hr = m_mft->SetOutputType(0, outType.Get(), 0);
        }
        if (FAILED(hr) || !outType) {
            ComPtr<IMFMediaType> chosen;
            if (!pickNv12(&chosen)) {
                *error = QCoreApplication::translate("Sniff", "解码器不提供 NV12 视频输出");
                return false;
            }
            hr = m_mft->SetOutputType(0, chosen.Get(), 0);
            if (FAILED(hr)) {
                *error = QCoreApplication::translate("Sniff", "设置 NV12 解码输出格式失败（%1）").arg(hrHex(hr));
                return false;
            }
            outType = chosen;
        }
        m_outType = outType;
        UINT32 w = 0, h = 0;
        if (SUCCEEDED(MFGetAttributeSize(m_outType.Get(), MF_MT_FRAME_SIZE, &w, &h))
            && w > 0 && h > 0) {
            if (m_width <= 0 || m_height <= 0) {
                m_width = int(w);
                m_height = int(h);
            }
        }
        return true;
    }

    bool handleStreamChange(QString *error)
    {
        ComPtr<IMFMediaType> chosen;
        for (DWORD i = 0; i < 64; ++i) {
            ComPtr<IMFMediaType> avail;
            if (FAILED(m_mft->GetOutputAvailableType(0, i, &avail)))
                break;
            GUID sub = {};
            if (SUCCEEDED(avail->GetGUID(MF_MT_SUBTYPE, &sub))
                && IsEqualGUID(sub, MFVideoFormat_NV12)) {
                chosen = avail;
                break;
            }
        }
        if (!chosen) {
            *error = QCoreApplication::translate("Sniff", "解码器输出格式发生变化且不再提供 NV12 输出");
            return false;
        }
        HRESULT hr = m_mft->SetOutputType(0, chosen.Get(), 0);
        if (FAILED(hr)) {
            *error = QCoreApplication::translate("Sniff", "切换解码输出格式失败（%1）").arg(hrHex(hr));
            return false;
        }
        m_outType = chosen;
        UINT32 w = 0, h = 0;
        if (SUCCEEDED(MFGetAttributeSize(chosen.Get(), MF_MT_FRAME_SIZE, &w, &h))
            && w > 0 && h > 0) {
            m_width = int(w);
            m_height = int(h);
        }
        if (m_alloc) {
            m_alloc->UninitializeSampleAllocator();
            hr = m_alloc->InitializeSampleAllocator(16, m_outType.Get());
            if (FAILED(hr)) {
                *error = QCoreApplication::translate("Sniff", "重建 DX11 视频采样分配器失败（%1）").arg(hrHex(hr));
                return false;
            }
        }
        return true;
    }

    bool drain(const Sink &sink, QString *error, bool *cancelled)
    {
        for (int guard = 0; guard < 4096; ++guard) {
            if (cancelled && *cancelled)
                return true;
            ComPtr<IMFSample> allocated;
            // DXVA decoders can own their output surfaces. In that mode the
            // MFT requires a null pSample; supplying our allocator's sample
            // makes ProcessOutput fail with E_INVALIDARG (notably for HEVC).
            // Query again after stream changes, which can change these flags.
            MFT_OUTPUT_STREAM_INFO streamInfo{};
            HRESULT hr = m_mft->GetOutputStreamInfo(0, &streamInfo);
            if (FAILED(hr)) {
                *error = QStringLiteral("GetOutputStreamInfo failed (%1)").arg(hrHex(hr));
                return false;
            }
            const bool providesSamples =
                (streamInfo.dwFlags & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES
                                       | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES)) != 0;
            if (!providesSamples)
                hr = m_alloc ? m_alloc->AllocateSample(&allocated) : E_FAIL;
            if (FAILED(hr) || (!providesSamples && !allocated)) {
                *error = QCoreApplication::translate("Sniff", "分配 DX11 解码视频采样失败（%1）").arg(hrHex(hr));
                return false;
            }
            MFT_OUTPUT_DATA_BUFFER out{};
            out.dwStreamID = 0;
            out.pSample = allocated.Get();
            DWORD status = 0;
            hr = m_mft->ProcessOutput(0, 1, &out, &status);

            // pSample may be replaced by the decoder with a sample from its own
            // internal surface pool. The returned pointer carries a reference
            // that the caller owns and must release; leaking it exhausts the
            // decoder surface pool and makes ProcessOutput block.
            ComPtr<IMFSample> result;
            if (out.pSample) {
                if (out.pSample == allocated.Get()) {
                    result = allocated;
                } else {
                    // Do not use ComPtr::Attach here: MinGW's WRL implementation
                    // AddRefs inside Attach, which would leak the returned ref.
                    result = out.pSample;
                    out.pSample->Release();
                }
                out.pSample = nullptr;
            }
            if (out.pEvents) {
                out.pEvents->Release();
                out.pEvents = nullptr;
            }
            if (hr == MF_E_TRANSFORM_NEED_MORE_INPUT)
                return true;
            if (hr == MF_E_TRANSFORM_STREAM_CHANGE) {
                if (!handleStreamChange(error))
                    return false;
                continue;
            }
            if (FAILED(hr)) {
                *error = QCoreApplication::translate("Sniff", "H.264/H.265 解码输出失败（%1）").arg(hrHex(hr))
                         + QStringLiteral(" [output flags=0x%1, sample=%2]")
                               .arg(streamInfo.dwFlags, 0, 16)
                               .arg(providesSamples ? QStringLiteral("decoder")
                                                    : QStringLiteral("caller"));
                return false;
            }
            if (!result)
                continue;

            ComPtr<IMFMediaBuffer> buffer;
            hr = result->GetBufferByIndex(0, &buffer);
            if (FAILED(hr) || !buffer)
                continue;
            ComPtr<IMFDXGIBuffer> dxgiBuffer;
            hr = buffer.As(&dxgiBuffer);
            if (FAILED(hr) || !dxgiBuffer) {
                *error = QCoreApplication::translate("Sniff", "解码器未输出 DX11 视频纹理");
                return false;
            }
            ComPtr<ID3D11Texture2D> texture;
            hr = dxgiBuffer->GetResource(IID_PPV_ARGS(&texture));
            if (FAILED(hr) || !texture) {
                *error = QCoreApplication::translate("Sniff", "无法获取 DX11 解码视频纹理（%1）").arg(hrHex(hr));
                return false;
            }
            UINT subresource = 0;
            dxgiBuffer->GetSubresourceIndex(&subresource);

            D3D11_TEXTURE2D_DESC texDesc = {};
            texture->GetDesc(&texDesc);
            std::shared_ptr<PooledTexture> lease =
                m_framePool ? m_framePool->acquire(m_device.Get(), texDesc.Width,
                                                   texDesc.Height, texDesc.Format, error)
                            : nullptr;
            if (!lease)
                return false;
            m_context->CopySubresourceRegion(lease->texture.Get(), 0, 0, 0, 0,
                                             texture.Get(), subresource, nullptr);

            DecodedFrame frame;
            frame.lease = lease;
            frame.texture = lease->texture;
            frame.subresource = 0;
            frame.width = m_width;
            frame.height = m_height;
            LONGLONG t = 0;
            if (SUCCEEDED(result->GetSampleTime(&t)))
                frame.ptsMs = t > 0 ? qint64(t / 10000) : 0;

            // Release the decoder-owned output sample immediately while the
            // extracted texture/buffer references are still alive; deferring
            // its release can stall the hardware decoder MFT.
            result.Reset();
            allocated.Reset();
            buffer.Reset();
            dxgiBuffer.Reset();
            texture.Reset();

            if (!sink(std::move(frame))) {
                if (cancelled)
                    *cancelled = true;
                return true;
            }
        }
        *error = QCoreApplication::translate("Sniff", "解码器输出队列异常");
        return false;
    }

    bool m_h265 = false;
    int m_width = 0;
    int m_height = 0;
    UINT m_resetToken = 0;
    ComPtr<ID3D11Device> m_device;
    ComPtr<ID3D11DeviceContext> m_context;
    ComPtr<IMFDXGIDeviceManager> m_devMgr;
    ComPtr<IMFTransform> m_mft;
    ComPtr<IMFVideoSampleAllocatorEx> m_alloc;
    ComPtr<IMFMediaType> m_outType;
    std::shared_ptr<FrameTexturePool> m_framePool;
};

// ---------------------------------------------------------------------------
// D3D11 NV12 renderer (swap chain + shaders), used on the GUI thread.
// ---------------------------------------------------------------------------

class D3D11VideoRenderer
{
public:
    ~D3D11VideoRenderer() { close(); }

    bool init(QString *error)
    {
        UINT flags = D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT;
        D3D_FEATURE_LEVEL levels[] = {
            D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0,
            D3D_FEATURE_LEVEL_10_1, D3D_FEATURE_LEVEL_10_0
        };
        D3D_FEATURE_LEVEL got = D3D_FEATURE_LEVEL_11_0;
        HRESULT hr = D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, flags,
                                       levels, 4, D3D11_SDK_VERSION, &m_device, &got,
                                       &m_context);
        if (hr == E_INVALIDARG) {
            // Older runtime: retry without 11_1.
            D3D_FEATURE_LEVEL levels2[] = {
                D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_1,
                D3D_FEATURE_LEVEL_10_0, D3D_FEATURE_LEVEL_9_3
            };
            hr = D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, flags,
                                   levels2, 4, D3D11_SDK_VERSION, &m_device, &got,
                                   &m_context);
        }
        if (FAILED(hr)) {
            *error = QCoreApplication::translate("Sniff", "创建 DX11 设备失败（%1）").arg(hrHex(hr));
            return false;
        }
        ComPtr<ID3D10Multithread> mt;
        if (SUCCEEDED(m_device.As(&mt)))
            mt->SetMultithreadProtected(TRUE);

        if (!createShaders(error))
            return false;
        return true;
    }

    ID3D11Device *device() const { return m_device.Get(); }
    bool hasDevice() const { return m_device != nullptr; }

    bool createSwapChain(HWND hwnd, QString *error)
    {
        closeSwapChain();
        if (!m_device || !hwnd) {
            *error = QCoreApplication::translate("Sniff", "无效的 DX11 窗口句柄");
            return false;
        }
        RECT rc = {};
        GetClientRect(hwnd, &rc);
        int w = qMax(1, int(rc.right - rc.left));
        int h = qMax(1, int(rc.bottom - rc.top));

        ComPtr<IDXGIDevice> dxgiDevice;
        ComPtr<IDXGIAdapter> adapter;
        ComPtr<IDXGIFactory2> factory;
        HRESULT hr = m_device.As(&dxgiDevice);
        if (SUCCEEDED(hr))
            hr = dxgiDevice->GetAdapter(&adapter);
        if (SUCCEEDED(hr))
            hr = adapter->GetParent(IID_PPV_ARGS(&factory));
        if (FAILED(hr)) {
            *error = QCoreApplication::translate("Sniff", "获取 DXGI 工厂失败（%1）").arg(hrHex(hr));
            return false;
        }

        DXGI_SWAP_CHAIN_DESC1 desc = {};
        desc.Width = UINT(w);
        desc.Height = UINT(h);
        desc.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
        desc.SampleDesc.Count = 1;
        desc.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
        desc.BufferCount = 2;
        desc.Scaling = DXGI_SCALING_STRETCH;
        desc.AlphaMode = DXGI_ALPHA_MODE_UNSPECIFIED;
        const DXGI_SWAP_EFFECT effects[] = {
            DXGI_SWAP_EFFECT_FLIP_DISCARD, DXGI_SWAP_EFFECT_DISCARD
        };
        for (DXGI_SWAP_EFFECT effect : effects) {
            desc.SwapEffect = effect;
            hr = factory->CreateSwapChainForHwnd(m_device.Get(), hwnd, &desc,
                                                 nullptr, nullptr, &m_swap);
            if (SUCCEEDED(hr))
                break;
        }
        if (FAILED(hr) || !m_swap) {
            *error = QCoreApplication::translate("Sniff", "创建 DX11 交换链失败（%1）").arg(hrHex(hr));
            return false;
        }
        m_hwnd = hwnd;
        m_swapW = w;
        m_swapH = h;
        if (!createRenderTarget(error))
            return false;
        return true;
    }

    void resizeSwapChain()
    {
        if (!m_swap || !m_hwnd)
            return;
        RECT rc = {};
        GetClientRect(m_hwnd, &rc);
        const int w = int(rc.right - rc.left);
        const int h = int(rc.bottom - rc.top);
        if (w <= 0 || h <= 0 || (w == m_swapW && h == m_swapH))
            return;
        m_rtv.Reset();
        if (SUCCEEDED(m_swap->ResizeBuffers(0, UINT(w), UINT(h), DXGI_FORMAT_UNKNOWN, 0))) {
            m_swapW = w;
            m_swapH = h;
            QString err;
            createRenderTarget(&err);
        }
    }

    bool ensureSwapChain(HWND hwnd, QString *error)
    {
        if (m_swap && m_hwnd == hwnd)
            return true;
        if (!hwnd)
            return false;
        return createSwapChain(hwnd, error);
    }

    bool renderFrame(ID3D11Texture2D *texture, UINT subresource, int frameW, int frameH,
                     QString *error)
    {
        if (!m_swap || !m_rtv || !texture || !m_context)
            return false;
        ComPtr<ID3D11Texture2D> backBuffer;
        HRESULT hr = m_swap->GetBuffer(0, IID_PPV_ARGS(&backBuffer));
        if (FAILED(hr) || !backBuffer) {
            *error = QCoreApplication::translate("Sniff", "获取 DX11 后备缓冲失败（%1）").arg(hrHex(hr));
            return false;
        }
        D3D11_TEXTURE2D_DESC backDesc = {};
        backBuffer->GetDesc(&backDesc);
        D3D11_TEXTURE2D_DESC texDesc = {};
        texture->GetDesc(&texDesc);

        ID3D11RenderTargetView *rtv = m_rtv.Get();
        m_context->OMSetRenderTargets(1, &rtv, nullptr);
        const float black[4] = {0.0f, 0.0f, 0.0f, 1.0f};
        m_context->ClearRenderTargetView(m_rtv.Get(), black);

        // The decoder's sample allocator hands out a decoder-only NV12
        // texture array (D3D11_BIND_DECODER, no D3D11_BIND_SHADER_RESOURCE),
        // and the current frame is one array slice. Copy that slice into a
        // regular shader-readable NV12 texture; if a texture already has
        // shader-resource support, use it directly.
        const UINT slice = texDesc.MipLevels > 1 ? subresource / texDesc.MipLevels : subresource;
        ID3D11Texture2D *srvTexture = texture;
        D3D11_TEXTURE2D_DESC srvTexDesc = texDesc;
        if ((texDesc.BindFlags & D3D11_BIND_SHADER_RESOURCE) == 0) {
            if (!m_nv12Copy || m_copyW != texDesc.Width || m_copyH != texDesc.Height
                || m_copyFormat != texDesc.Format) {
                m_nv12Copy.Reset();
                D3D11_TEXTURE2D_DESC copyDesc = {};
                copyDesc.Width = texDesc.Width;
                copyDesc.Height = texDesc.Height;
                copyDesc.MipLevels = 1;
                copyDesc.ArraySize = 1;
                copyDesc.Format = texDesc.Format;
                copyDesc.SampleDesc.Count = 1;
                copyDesc.Usage = D3D11_USAGE_DEFAULT;
                copyDesc.BindFlags = D3D11_BIND_SHADER_RESOURCE;
                hr = m_device->CreateTexture2D(&copyDesc, nullptr, &m_nv12Copy);
                if (FAILED(hr)) {
                    *error = QCoreApplication::translate("Sniff", "创建 NV12 渲染纹理失败（%1）").arg(hrHex(hr));
                    return false;
                }
                m_copyW = texDesc.Width;
                m_copyH = texDesc.Height;
                m_copyFormat = texDesc.Format;
            }
            m_context->CopySubresourceRegion(m_nv12Copy.Get(), 0, 0, 0, 0,
                                             texture, subresource, nullptr);
            srvTexture = m_nv12Copy.Get();
            srvTexDesc = {};
            srvTexture->GetDesc(&srvTexDesc);
        }

        D3D11_SHADER_RESOURCE_VIEW_DESC srvDesc = {};
        srvDesc.Format = DXGI_FORMAT_R8_UNORM;
        if (srvTexDesc.ArraySize > 1) {
            srvDesc.ViewDimension = D3D11_SRV_DIMENSION_TEXTURE2DARRAY;
            srvDesc.Texture2DArray.MostDetailedMip = 0;
            srvDesc.Texture2DArray.MipLevels = 1;
            srvDesc.Texture2DArray.FirstArraySlice = slice;
            srvDesc.Texture2DArray.ArraySize = 1;
        } else {
            srvDesc.ViewDimension = D3D11_SRV_DIMENSION_TEXTURE2D;
            srvDesc.Texture2D.MostDetailedMip = 0;
            srvDesc.Texture2D.MipLevels = 1;
        }
        ComPtr<ID3D11ShaderResourceView> ySrv;
        hr = m_device->CreateShaderResourceView(srvTexture, &srvDesc, &ySrv);
        if (FAILED(hr)) {
            *error = QCoreApplication::translate("Sniff", "创建 NV12 Y 平面视图失败（%1）").arg(hrHex(hr));
            return false;
        }
        srvDesc.Format = DXGI_FORMAT_R8G8_UNORM;
        ComPtr<ID3D11ShaderResourceView> uvSrv;
        hr = m_device->CreateShaderResourceView(srvTexture, &srvDesc, &uvSrv);
        if (FAILED(hr)) {
            *error = QCoreApplication::translate("Sniff", "创建 NV12 UV 平面视图失败（%1）").arg(hrHex(hr));
            return false;
        }

        const int srcW = frameW > 0 ? frameW : int(texDesc.Width);
        const int srcH = frameH > 0 ? frameH : int(texDesc.Height);
        const float aspect = (srcH > 0) ? float(srcW) / float(srcH) : 16.0f / 9.0f;
        float vw = float(backDesc.Width);
        float vh = float(backDesc.Height);
        if (vw / qMax(1.0f, vh) > aspect)
            vw = vh * aspect;
        else
            vh = vw / aspect;
        D3D11_VIEWPORT vp = {};
        vp.TopLeftX = (float(backDesc.Width) - vw) * 0.5f;
        vp.TopLeftY = (float(backDesc.Height) - vh) * 0.5f;
        vp.Width = vw;
        vp.Height = vh;
        vp.MinDepth = 0.0f;
        vp.MaxDepth = 1.0f;
        m_context->RSSetViewports(1, &vp);

        const float uvScale[4] = {
            float(srcW) / float(qMax(1u, texDesc.Width)),
            float(srcH) / float(qMax(1u, texDesc.Height)),
            0.0f, 0.0f
        };
        D3D11_MAPPED_SUBRESOURCE mapped = {};
        if (m_cb && SUCCEEDED(m_context->Map(m_cb.Get(), 0, D3D11_MAP_WRITE_DISCARD, 0, &mapped))) {
            std::memcpy(mapped.pData, uvScale, sizeof(uvScale));
            m_context->Unmap(m_cb.Get(), 0);
        }

        m_context->IASetInputLayout(nullptr);
        m_context->IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
        m_context->VSSetShader(m_vs.Get(), nullptr, 0);
        m_context->PSSetShader(m_ps.Get(), nullptr, 0);
        ID3D11SamplerState *sampler = m_sampler.Get();
        m_context->PSSetSamplers(0, 1, &sampler);
        ID3D11Buffer *cb = m_cb.Get();
        m_context->PSSetConstantBuffers(0, 1, &cb);
        ID3D11ShaderResourceView *srvs[2] = {ySrv.Get(), uvSrv.Get()};
        m_context->PSSetShaderResources(0, 2, srvs);
        m_context->Draw(3, 0);
        ID3D11ShaderResourceView *nullSrvs[2] = {nullptr, nullptr};
        m_context->PSSetShaderResources(0, 2, nullSrvs);

        hr = m_swap->Present(0, 0);
        if (hr == DXGI_ERROR_DEVICE_REMOVED || hr == DXGI_ERROR_DEVICE_RESET) {
            *error = QCoreApplication::translate("Sniff", "DX11 设备丢失（%1）").arg(hrHex(hr));
            return false;
        }
        return true;
    }

    void renderBlack()
    {
        if (!m_swap || !m_rtv || !m_context)
            return;
        ID3D11RenderTargetView *rtv = m_rtv.Get();
        m_context->OMSetRenderTargets(1, &rtv, nullptr);
        const float black[4] = {0.0f, 0.0f, 0.0f, 1.0f};
        m_context->ClearRenderTargetView(m_rtv.Get(), black);
        m_swap->Present(0, 0);
    }

    void closeSwapChain()
    {
        if (m_context)
            m_context->OMSetRenderTargets(0, nullptr, nullptr);
        m_rtv.Reset();
        m_swap.Reset();
        m_hwnd = nullptr;
        m_swapW = m_swapH = 0;
    }

    void close()
    {
        closeSwapChain();
        m_nv12Copy.Reset();
        m_copyW = m_copyH = 0;
        m_copyFormat = DXGI_FORMAT_UNKNOWN;
        m_cb.Reset();
        m_sampler.Reset();
        m_ps.Reset();
        m_vs.Reset();
        m_context.Reset();
        m_device.Reset();
    }

private:
    bool createRenderTarget(QString *error)
    {
        ComPtr<ID3D11Texture2D> back;
        HRESULT hr = m_swap->GetBuffer(0, IID_PPV_ARGS(&back));
        if (FAILED(hr)) {
            *error = QCoreApplication::translate("Sniff", "获取 DX11 后备缓冲失败（%1）").arg(hrHex(hr));
            return false;
        }
        hr = m_device->CreateRenderTargetView(back.Get(), nullptr, &m_rtv);
        if (FAILED(hr)) {
            *error = QCoreApplication::translate("Sniff", "创建 DX11 渲染目标失败（%1）").arg(hrHex(hr));
            return false;
        }
        return true;
    }

    bool createShaders(QString *error)
    {
        static const char vsSource[] = R"(
struct VSOut { float4 pos : SV_POSITION; float2 uv : TEXCOORD0; };
VSOut main(uint id : SV_VertexID) {
    VSOut o;
    float2 uv = float2((id << 1) & 2, id & 2);
    o.uv = uv;
    o.pos = float4(uv.x * 2.0 - 1.0, 1.0 - uv.y * 2.0, 0.0, 1.0);
    return o;
}
)";
        static const char psSource[] = R"(
cbuffer CB : register(b0) { float2 uvScale; float2 pad; };
Texture2D<float> texY : register(t0);
Texture2D<float2> texUV : register(t1);
SamplerState samp : register(s0);
float4 main(float4 pos : SV_POSITION, float2 uv : TEXCOORD0) : SV_TARGET {
    float2 st = uv * uvScale;
    float y = texY.Sample(samp, st).r;
    float2 c = texUV.Sample(samp, st).rg;
    float Y = (y * 255.0 - 16.0) / 219.0;
    float U = (c.x * 255.0 - 128.0) / 224.0;
    float V = (c.y * 255.0 - 128.0) / 224.0;
    float r = Y + 1.596 * V;
    float g = Y - 0.392 * U - 0.813 * V;
    float b = Y + 2.017 * U;
    return float4(saturate(float3(r, g, b)), 1.0);
}
)";
        ComPtr<ID3DBlob> vsBlob, psBlob, errBlob;
        HRESULT hr = D3DCompile(vsSource, sizeof(vsSource) - 1, "vs", nullptr, nullptr,
                                "main", "vs_5_0", 0, 0, &vsBlob, &errBlob);
        if (FAILED(hr)) {
            *error = QCoreApplication::translate("Sniff", "编译 DX11 顶点着色器失败");
            return false;
        }
        hr = D3DCompile(psSource, sizeof(psSource) - 1, "ps", nullptr, nullptr,
                        "main", "ps_5_0", 0, 0, &psBlob, &errBlob);
        if (FAILED(hr)) {
            *error = QCoreApplication::translate("Sniff", "编译 DX11 像素着色器失败");
            return false;
        }
        hr = m_device->CreateVertexShader(vsBlob->GetBufferPointer(),
                                          vsBlob->GetBufferSize(), nullptr, &m_vs);
        if (FAILED(hr)) {
            *error = QCoreApplication::translate("Sniff", "创建 DX11 顶点着色器失败（%1）").arg(hrHex(hr));
            return false;
        }
        hr = m_device->CreatePixelShader(psBlob->GetBufferPointer(),
                                         psBlob->GetBufferSize(), nullptr, &m_ps);
        if (FAILED(hr)) {
            *error = QCoreApplication::translate("Sniff", "创建 DX11 像素着色器失败（%1）").arg(hrHex(hr));
            return false;
        }
        D3D11_SAMPLER_DESC sd = {};
        sd.Filter = D3D11_FILTER_MIN_MAG_MIP_LINEAR;
        sd.AddressU = sd.AddressV = sd.AddressW = D3D11_TEXTURE_ADDRESS_CLAMP;
        sd.MinLOD = 0.0f;
        sd.MaxLOD = D3D11_FLOAT32_MAX;
        hr = m_device->CreateSamplerState(&sd, &m_sampler);
        if (FAILED(hr)) {
            *error = QCoreApplication::translate("Sniff", "创建 DX11 采样器失败（%1）").arg(hrHex(hr));
            return false;
        }
        D3D11_BUFFER_DESC bd = {};
        bd.ByteWidth = 16;
        bd.Usage = D3D11_USAGE_DYNAMIC;
        bd.BindFlags = D3D11_BIND_CONSTANT_BUFFER;
        bd.CPUAccessFlags = D3D11_CPU_ACCESS_WRITE;
        hr = m_device->CreateBuffer(&bd, nullptr, &m_cb);
        if (FAILED(hr)) {
            *error = QCoreApplication::translate("Sniff", "创建 DX11 常量缓冲失败（%1）").arg(hrHex(hr));
            return false;
        }
        return true;
    }

    ComPtr<ID3D11Device> m_device;
    ComPtr<ID3D11DeviceContext> m_context;
    ComPtr<IDXGISwapChain1> m_swap;
    ComPtr<ID3D11RenderTargetView> m_rtv;
    ComPtr<ID3D11VertexShader> m_vs;
    ComPtr<ID3D11PixelShader> m_ps;
    ComPtr<ID3D11SamplerState> m_sampler;
    ComPtr<ID3D11Buffer> m_cb;
    ComPtr<ID3D11Texture2D> m_nv12Copy;
    UINT m_copyW = 0;
    UINT m_copyH = 0;
    DXGI_FORMAT m_copyFormat = DXGI_FORMAT_UNKNOWN;
    HWND m_hwnd = nullptr;
    int m_swapW = 0;
    int m_swapH = 0;
};

#endif // Q_OS_WIN

} // namespace

struct Dx11VideoPlayerDialog::Impl {
    enum class State { Stopped, Playing, Paused, Ended };

    QDialog *q = nullptr;
    QWidget *surface = nullptr;
    QLabel *infoLabel = nullptr;
    QPushButton *playPauseBtn = nullptr;
    QPushButton *stopBtn = nullptr;
    QSlider *positionSlider = nullptr;
    QLabel *timeLabel = nullptr;
    QTimer *timer = nullptr;

    QString title;
    QString codec;
    QString error;
    bool ready = false;
    bool errorShown = false;
    bool dragging = false;
    bool started = false;

    QVector<VideoAccessUnit> aus;
    QVector<int> keyframes;
    QByteArray seqHeader;
    int srcW = 0;
    int srcH = 0;
    int frameDurationMs = 33;
    qint64 durationMs = 0;
    qint64 lastPtsMs = 0;

    State state = State::Stopped;
    qint64 basePosMs = 0;
    qint64 pausedPosMs = 0;
    bool clockRunning = false;
    QElapsedTimer clock;

    std::shared_ptr<SharedPlayback> shared;
    std::thread worker;
    DecodedFrame currentFrame;
    std::shared_ptr<std::atomic<int>> decodedCount;
    int presentedFrames = 0;

#ifdef Q_OS_WIN
    D3D11VideoRenderer renderer;
#endif
    QString backend;
    QString lastRenderError;

    ~Impl() { shutdown(); }

    qint64 currentPosition() const
    {
        switch (state) {
        case State::Playing:
            if (clockRunning)
                return qBound<qint64>(0, basePosMs + clock.elapsed(), qMax<qint64>(0, durationMs));
            return basePosMs;
        case State::Paused:
            return pausedPosMs;
        case State::Ended:
            return durationMs;
        case State::Stopped:
        default:
            return 0;
        }
    }

    void updateInfoText()
    {
        if (!infoLabel || !q)
            return;
        if (!errorShown) {
            QString text = title;
            if (ready) {
                text += QStringLiteral("\n%1").arg(backend);
                if (srcW > 0 && srcH > 0)
                    text += QStringLiteral(" · %1×%2").arg(srcW).arg(srcH);
                text += QCoreApplication::translate("Sniff", " · %1 帧 · 时长 %2 · 使用系统 Media Foundation 解码器 + DX11 渲染")
                            .arg(aus.size())
                            .arg(formatTime(durationMs));
            } else {
                text += QStringLiteral("\n%1").arg(error);
            }
            infoLabel->setText(text);
        }
    }

    void showError(const QString &msg)
    {
        if (errorShown)
            return;
        errorShown = true;
        if (infoLabel) {
            infoLabel->setText(
                QCoreApplication::translate("Sniff", "%1\nDX11 播放失败：%2").arg(title, msg));
        }
    }

    void stopWorker()
    {
        if (shared) {
            currentFrame = DecodedFrame();
            {
                std::lock_guard<std::mutex> lock(shared->mtx);
                shared->stop = true;
                shared->queue.clear();
                shared->cv.notify_all();
            }
            if (worker.joinable())
                worker.join();
            shared.reset();
        } else if (worker.joinable()) {
            worker.join();
        }
        currentFrame = DecodedFrame();
    }

    void shutdown()
    {
        if (timer)
            timer->stop();
        stopWorker();
#ifdef Q_OS_WIN
        renderer.close();
#endif
    }

    void renderCurrentFrame()
    {
#ifdef Q_OS_WIN
        if (!ready || !currentFrame.texture)
            return;
        if (!surface || !q)
            return;
        QString err;
        HWND hwnd = reinterpret_cast<HWND>(surface->winId());
        if (!renderer.ensureSwapChain(hwnd, &err)) {
            if (!err.isEmpty() && err != lastRenderError) {
                lastRenderError = err;
                showError(err);
            }
            return;
        }
        if (!renderer.renderFrame(currentFrame.texture.Get(), currentFrame.subresource,
                                  currentFrame.width, currentFrame.height, &err)) {
            if (!err.isEmpty() && err != lastRenderError) {
                lastRenderError = err;
                showError(err);
            }
            return;
        }
        ++presentedFrames;
#endif
    }

    void renderBlack()
    {
#ifdef Q_OS_WIN
        if (!ready || !surface || !q)
            return;
        if (surface->winId() != 0)
            renderer.renderBlack();
#endif
    }

    void updateUi()
    {
        if (!q)
            return;
        const qint64 pos = currentPosition();
        if (positionSlider) {
            const int maxMs = int(qMin<qint64>(qMax<qint64>(0, durationMs), 0x7fffffffLL));
            if (positionSlider->maximum() != maxMs)
                positionSlider->setRange(0, maxMs);
            positionSlider->setEnabled(ready && durationMs > 0);
            if (!dragging)
                positionSlider->setValue(int(qMax<qint64>(0, pos)));
        }
        if (timeLabel)
            timeLabel->setText(QStringLiteral("%1 / %2").arg(formatTime(pos), formatTime(durationMs)));
        if (playPauseBtn) {
            playPauseBtn->setEnabled(ready);
            switch (state) {
            case State::Playing:
                playPauseBtn->setText(QCoreApplication::translate("Sniff", "暂停"));
                break;
            case State::Paused:
                playPauseBtn->setText(QCoreApplication::translate("Sniff", "继续"));
                break;
            case State::Ended:
                playPauseBtn->setText(QCoreApplication::translate("Sniff", "重播"));
                break;
            case State::Stopped:
            default:
                playPauseBtn->setText(QCoreApplication::translate("Sniff", "播放"));
                break;
            }
        }
        if (stopBtn)
            stopBtn->setEnabled(ready && (state == State::Playing || state == State::Paused));
    }

    void startPlayback(qint64 startMs, bool autoPlay)
    {
#ifdef Q_OS_WIN
        if (!ready)
            return;
        stopWorker();
        if (startMs < 0)
            startMs = 0;
        if (startMs > durationMs)
            startMs = durationMs;
        if (durationMs > 0 && startMs == durationMs && !autoPlay)
            startMs = qMax<qint64>(0, durationMs - 1);

        int keyAu = 0;
        for (int idx : keyframes) {
            if (idx >= 0 && idx < aus.size() && aus.at(idx).ptsMs <= startMs)
                keyAu = idx;
            else if (idx >= 0 && idx < aus.size() && aus.at(idx).ptsMs > startMs)
                break;
        }

        shared = std::make_shared<SharedPlayback>();
        shared->maxQueue = 8;
        basePosMs = startMs;
        pausedPosMs = startMs;
        state = autoPlay ? State::Playing : State::Paused;
        clock.restart();
        clockRunning = autoPlay;
        errorShown = false;

        auto st = shared;
        auto decoderOwner = std::make_shared<std::shared_ptr<void>>();
        auto ausPtr = std::make_shared<QVector<VideoAccessUnit>>(aus);
        const QByteArray seq = seqHeader;
        const bool isH265 = codec == QLatin1String("H265");
        const int width = srcW;
        const int height = srcH;
        const int frameDur = frameDurationMs;
        const qint64 dropBefore = startMs;
        const int startIndex = keyAu;
        auto count = decodedCount;
        ID3D11Device *device = renderer.device();

        worker = std::thread([st, device, ausPtr, seq, isH265, width, height, frameDur,
                              dropBefore, startIndex, count]() {
            HRESULT coHr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
            const bool coInit = SUCCEEDED(coHr);
            HRESULT mfHr = MFStartup(MF_VERSION);
            if (FAILED(mfHr)) {
                std::lock_guard<std::mutex> lock(st->mtx);
                st->error = QCoreApplication::translate("Sniff", "Media Foundation 初始化失败（%1）").arg(hrHex(mfHr));
                st->eof = true;
                st->cv.notify_all();
                if (coInit)
                    CoUninitialize();
                return;
            }

            auto decoder = std::make_shared<MfVideoDecoder>();
            QString err;
            if (!decoder->init(device, isH265, seq, width, height, frameDur, &err)) {
                {
                    std::lock_guard<std::mutex> lock(st->mtx);
                    st->error = err;
                    st->eof = true;
                    st->cv.notify_all();
                }
                MFShutdown();
                if (coInit)
                    CoUninitialize();
                return;
            }
            {
                std::lock_guard<std::mutex> lock(st->mtx);
                st->decoderHolder = decoder;
            }

            auto stopped = [&]() {
                std::lock_guard<std::mutex> lock(st->mtx);
                return st->stop;
            };
            auto sink = [&](DecodedFrame &&frame) -> bool {
                if (frame.ptsMs < dropBefore)
                    return true;
                std::unique_lock<std::mutex> lock(st->mtx);
                if (st->stop)
                    return false;
                st->cv.wait(lock, [&]() { return st->stop || st->queue.size() < st->maxQueue; });
                if (st->stop)
                    return false;
                st->queue.push_back(std::move(frame));
                if (count)
                    count->fetch_add(1);
                lock.unlock();
                st->cv.notify_all();
                return true;
            };

            bool cancelled = false;
            for (int i = startIndex; i < ausPtr->size(); ++i) {
                if (stopped())
                    break;
                const VideoAccessUnit &au = ausPtr->at(i);
                if (!decoder->decode(au.data, au.ptsMs, frameDur, sink, &err, &cancelled)) {
                    if (!stopped()) {
                        std::lock_guard<std::mutex> lock(st->mtx);
                        st->error = err;
                        st->eof = true;
                        st->cv.notify_all();
                    }
                    MFShutdown();
                    if (coInit)
                        CoUninitialize();
                    return;
                }
                if (cancelled || stopped())
                    break;
            }
            if (!stopped()) {
                decoder->finish(sink, &err, &cancelled);
                if (!cancelled && !err.isEmpty() && !stopped()) {
                    std::lock_guard<std::mutex> lock(st->mtx);
                    st->error = err;
                }
            }
            {
                std::lock_guard<std::mutex> lock(st->mtx);
                st->eof = true;
                st->cv.notify_all();
            }
            MFShutdown();
            if (coInit)
                CoUninitialize();
        });

        if (timer && !timer->isActive())
            timer->start();
        updateUi();
#endif
    }

    void stopPlayback()
    {
        stopWorker();
        state = State::Stopped;
        clockRunning = false;
        basePosMs = 0;
        pausedPosMs = 0;
        errorShown = false;
        renderBlack();
        if (timer)
            timer->stop();
        updateInfoText();
        updateUi();
    }

    void togglePlay()
    {
        if (!ready)
            return;
        switch (state) {
        case State::Stopped:
            startPlayback(0, true);
            break;
        case State::Playing: {
            const qint64 pos = qBound<qint64>(0, basePosMs + clock.elapsed(),
                                              qMax<qint64>(0, durationMs));
            pausedPosMs = pos;
            clockRunning = false;
            state = State::Paused;
            updateUi();
            break;
        }
        case State::Paused:
            basePosMs = pausedPosMs;
            clock.restart();
            clockRunning = true;
            state = State::Playing;
            if (timer)
                timer->start();
            updateUi();
            break;
        case State::Ended:
            startPlayback(0, true);
            break;
        }
    }

    void seekTo(qint64 ms)
    {
        if (!ready)
            return;
        if (durationMs > 0)
            ms = qBound<qint64>(0, ms, durationMs);
        const bool wasPaused = (state == State::Paused);
        if (state == State::Stopped || state == State::Ended)
            startPlayback(ms, true);
        else
            startPlayback(ms, !wasPaused);
    }

    void tick()
    {
#ifdef Q_OS_WIN
        if (!ready)
            return;
        if (state == State::Stopped || state == State::Ended)
            return;

        const qint64 pos = currentPosition();
        bool needRender = false;
        bool eofNow = false;
        QString workerError;

        if (shared) {
            std::unique_lock<std::mutex> lock(shared->mtx);
            while (!shared->queue.empty()) {
                const DecodedFrame &front = shared->queue.front();
                const bool due = (front.ptsMs <= pos);
                const bool needFirst = !currentFrame.texture;
                if (!due && !needFirst)
                    break;
                if (state == State::Paused && !needFirst)
                    break;
                DecodedFrame frame = std::move(shared->queue.front());
                shared->queue.pop_front();
                lock.unlock();
                shared->cv.notify_all();
                currentFrame = std::move(frame);
                needRender = true;
                lock.lock();
            }
            eofNow = shared->eof && shared->queue.empty();
            workerError = shared->error;
        }

        if (needRender) {
            renderCurrentFrame();
            updateUi();
        }

        if (!workerError.isEmpty()) {
            const QString msg = workerError;
            stopWorker();
            state = State::Stopped;
            clockRunning = false;
            if (timer)
                timer->stop();
            updateUi();
            showError(msg);
            return;
        }

        if (state == State::Playing) {
            if (pos >= durationMs && eofNow) {
                state = State::Ended;
                clockRunning = false;
                basePosMs = durationMs;
                pausedPosMs = durationMs;
                if (timer)
                    timer->stop();
                updateUi();
                return;
            }
            updateUi();
        } else if (state == State::Paused) {
            updateUi();
        }
#endif
    }
};

Dx11VideoPlayerDialog::Dx11VideoPlayerDialog(const QVector<PacketRecord> &records,
                                             const StreamInfo &info,
                                             const QString &title,
                                             QWidget *parent)
    : QDialog(parent)
    , m_impl(new Impl)
{
    Impl &d = *m_impl;
    d.q = this;
    d.title = title;
    d.codec = info.codec;
    setWindowTitle(QCoreApplication::translate("Sniff", "RTP 播放（DX11）- %1").arg(title));
    resize(1100, 700);
    setMinimumSize(680, 460);

    auto *root = new QVBoxLayout(this);
    root->setContentsMargins(10, 10, 10, 10);
    root->setSpacing(8);

    d.infoLabel = new QLabel(this);
    d.infoLabel->setObjectName(QStringLiteral("infoLabel"));
    d.infoLabel->setWordWrap(true);
    d.infoLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    d.infoLabel->setStyleSheet(QStringLiteral("color: #aeb2b9; background: transparent;"));
    root->addWidget(d.infoLabel);

    d.surface = new QWidget(this);
    d.surface->setObjectName(QStringLiteral("videoSurface"));
    d.surface->setMinimumHeight(360);
    d.surface->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    d.surface->setAttribute(Qt::WA_NativeWindow, true);
    d.surface->setAttribute(Qt::WA_OpaquePaintEvent, true);
    d.surface->setAttribute(Qt::WA_NoSystemBackground, true);
    d.surface->setAutoFillBackground(false);
    QPalette pal = d.surface->palette();
    pal.setColor(QPalette::Window, QColor(0, 0, 0));
    d.surface->setPalette(pal);
    d.surface->installEventFilter(this);
    root->addWidget(d.surface, 1);

    auto *controls = new QHBoxLayout;
    controls->setSpacing(8);
    d.playPauseBtn = new QPushButton(QCoreApplication::translate("Sniff", "播放"), this);
    d.playPauseBtn->setObjectName(QStringLiteral("playPauseBtn"));
    d.playPauseBtn->setMinimumWidth(68);
    d.stopBtn = new QPushButton(QCoreApplication::translate("Sniff", "停止"), this);
    d.stopBtn->setObjectName(QStringLiteral("stopBtn"));
    d.positionSlider = new QSlider(Qt::Horizontal, this);
    d.positionSlider->setObjectName(QStringLiteral("positionSlider"));
    d.positionSlider->setRange(0, 0);
    d.timeLabel = new QLabel(QStringLiteral("00:00 / 00:00"), this);
    d.timeLabel->setObjectName(QStringLiteral("timeLabel"));
    d.timeLabel->setMinimumWidth(116);
    d.timeLabel->setAlignment(Qt::AlignCenter);
    auto *closeBtn = new QPushButton(QCoreApplication::translate("Sniff", "关闭"), this);
    controls->addWidget(d.playPauseBtn);
    controls->addWidget(d.stopBtn);
    controls->addWidget(d.positionSlider, 1);
    controls->addWidget(d.timeLabel);
    controls->addSpacing(8);
    controls->addWidget(closeBtn);
    root->addLayout(controls);

    d.timer = new QTimer(this);
    d.timer->setInterval(15);
    connect(d.timer, &QTimer::timeout, this, [this]() { m_impl->tick(); });
    connect(d.playPauseBtn, &QPushButton::clicked, this, [this]() { m_impl->togglePlay(); });
    connect(d.stopBtn, &QPushButton::clicked, this, [this]() { m_impl->stopPlayback(); });
    connect(d.positionSlider, &QSlider::sliderPressed, this, [this]() {
        m_impl->dragging = true;
    });
    connect(d.positionSlider, &QSlider::sliderMoved, this, [this](int value) {
        if (m_impl->timeLabel) {
            m_impl->timeLabel->setText(
                QStringLiteral("%1 / %2").arg(formatTime(value), formatTime(m_impl->durationMs)));
        }
    });
    connect(d.positionSlider, &QSlider::sliderReleased, this, [this]() {
        m_impl->dragging = false;
        m_impl->seekTo(m_impl->positionSlider->value());
    });
    connect(closeBtn, &QPushButton::clicked, this, &QDialog::accept);

    d.decodedCount = std::make_shared<std::atomic<int>>(0);

    QString err;
    d.aus = buildVideoAccessUnits(records, info, &d.seqHeader, &d.srcW, &d.srcH,
                                  &d.frameDurationMs, &err);
    if (d.aus.isEmpty()) {
        d.error = err.isEmpty() ? QCoreApplication::translate("Sniff", "无法解析该 RTP 视频流") : err;
        d.updateInfoText();
        d.updateUi();
        return;
    }
    d.lastPtsMs = d.aus.last().ptsMs;
    d.durationMs = d.lastPtsMs + qMax(1, d.frameDurationMs);
    for (int i = 0; i < d.aus.size(); ++i) {
        if (d.aus.at(i).keyframe)
            d.keyframes.append(i);
    }

#ifdef Q_OS_WIN
    if (!d.renderer.init(&d.error)) {
        d.updateInfoText();
        d.updateUi();
        return;
    }
    d.ready = true;
    d.backend = QCoreApplication::translate("Sniff", "Media Foundation %1 解码器（DX11 硬解）+ DX11 渲染")
                    .arg(d.codec);
#else
    d.error = QCoreApplication::translate("Sniff", "当前平台不支持 DX11 播放");
#endif
    d.updateInfoText();
    d.updateUi();
}

Dx11VideoPlayerDialog::~Dx11VideoPlayerDialog()
{
    if (m_impl) {
        m_impl->shutdown();
    }
    m_impl.reset();
}

bool Dx11VideoPlayerDialog::isReady() const
{
    return m_impl && m_impl->ready;
}

QString Dx11VideoPlayerDialog::errorString() const
{
    return m_impl ? m_impl->error : QString();
}

qint64 Dx11VideoPlayerDialog::durationMs() const
{
    return m_impl ? m_impl->durationMs : 0;
}

int Dx11VideoPlayerDialog::videoWidth() const
{
    return m_impl ? m_impl->srcW : 0;
}

int Dx11VideoPlayerDialog::videoHeight() const
{
    return m_impl ? m_impl->srcH : 0;
}

int Dx11VideoPlayerDialog::decodedFrames() const
{
    return m_impl && m_impl->decodedCount ? m_impl->decodedCount->load() : 0;
}

int Dx11VideoPlayerDialog::presentedFrames() const
{
    return m_impl ? m_impl->presentedFrames : 0;
}

QString Dx11VideoPlayerDialog::backendInfo() const
{
    return m_impl ? m_impl->backend : QString();
}

QString Dx11VideoPlayerDialog::currentPositionText() const
{
    return m_impl && m_impl->timeLabel ? m_impl->timeLabel->text() : QString();
}

QString Dx11VideoPlayerDialog::playbackStateName() const
{
    if (!m_impl)
        return QString();
    switch (m_impl->state) {
    case Impl::State::Playing: return QStringLiteral("playing");
    case Impl::State::Paused: return QStringLiteral("paused");
    case Impl::State::Ended: return QStringLiteral("ended");
    case Impl::State::Stopped:
    default: return QStringLiteral("stopped");
    }
}

bool Dx11VideoPlayerDialog::eventFilter(QObject *obj, QEvent *event)
{
    if (m_impl && obj == m_impl->surface) {
        if (event->type() == QEvent::Paint) {
            if (m_impl->ready && m_impl->currentFrame.texture)
                m_impl->renderCurrentFrame();
            return true;
        }
        if (event->type() == QEvent::Resize) {
#ifdef Q_OS_WIN
            if (m_impl->ready) {
                if (m_impl->currentFrame.texture)
                    m_impl->renderCurrentFrame();
                else
                    m_impl->renderBlack();
            }
#endif
            return false;
        }
    }
    return QDialog::eventFilter(obj, event);
}

void Dx11VideoPlayerDialog::showEvent(QShowEvent *event)
{
    QDialog::showEvent(event);
    if (m_impl && m_impl->ready && !m_impl->started) {
        m_impl->started = true;
        QTimer::singleShot(0, this, [this]() {
            if (m_impl && m_impl->ready && m_impl->state == Impl::State::Stopped)
                m_impl->startPlayback(0, true);
        });
    }
}

void Dx11VideoPlayerDialog::closeEvent(QCloseEvent *event)
{
    if (m_impl) {
        if (m_impl->timer)
            m_impl->timer->stop();
        m_impl->stopWorker();
    }
    QDialog::closeEvent(event);
}

QString playRtpVideo(QWidget *parent, const QVector<PacketRecord> &records, const StreamInfo &info,
                     const QString &title)
{
    Dx11VideoPlayerDialog dlg(records, info, title, parent);
    if (!dlg.isReady())
        return dlg.errorString().isEmpty() ? QCoreApplication::translate("Sniff", "无法初始化 DX11 视频播放器")
                                           : dlg.errorString();
    dlg.exec();
    return QString();
}

} // namespace media
