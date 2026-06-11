import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { ShieldCheck, Smartphone, Link2, Fingerprint, ArrowRight, ArrowLeft, SkipForward } from "lucide-react";
import { Button } from "../components/ui";

const STEPS = [
  {
    icon: <ShieldCheck size={48} className="text-accent" />,
    title: "Blockchain MFA Authentication",
    description: "Ứng dụng xác thực đa nhân tố (MFA) sử dụng blockchain để ghi bằng chứng audit bất biến. Kết hợp TOTP truyền thống, ZKPass passwordless, và zk-SNARK proofs."
  },
  {
    icon: <Smartphone size={48} className="text-primary" />,
    title: "Multi-Factor Authentication",
    description: "MFA yêu cầu nhiều lớp xác thực: mật khẩu + mã TOTP từ Google Authenticator. Ngay cả khi lộ mật khẩu, attacker vẫn không đăng nhập được."
  },
  {
    icon: <Link2 size={48} className="text-success" />,
    title: "Blockchain Audit Trail",
    description: "Mỗi lần xác thực (thành công hoặc thất bại) đều tạo event hash được anchor lên blockchain. Không ai có thể xóa hoặc sửa nhật ký."
  },
  {
    icon: <Fingerprint size={48} className="text-warning" />,
    title: "ZKPass Passwordless",
    description: "Đăng nhập không cần mật khẩu bằng zero-knowledge proof. Bạn chứng minh biết secret mà không tiết lộ secret. Server chỉ thấy commitment."
  }
];

export function OnboardingPage() {
  const [step, setStep] = useState(0);
  const navigate = useNavigate();

  const finish = () => {
    localStorage.setItem("blockchain-mfa-onboarded", "true");
    navigate("/enroll");
  };

  const skip = () => {
    localStorage.setItem("blockchain-mfa-onboarded", "true");
    navigate("/enroll");
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-background p-6">
      <div className="w-full max-w-lg">
        <div className="text-center mb-8">
          <div className="flex justify-center mb-6">{STEPS[step].icon}</div>
          <h1 className="text-2xl font-bold text-text mb-3">{STEPS[step].title}</h1>
          <p className="text-text-muted leading-relaxed">{STEPS[step].description}</p>
        </div>

        <div className="flex justify-center gap-2 mb-8">
          {STEPS.map((_, i) => (
            <div key={i} className={`w-2 h-2 rounded-full transition-colors ${i === step ? "bg-primary" : "bg-border"}`} />
          ))}
        </div>

        <div className="flex gap-3">
          {step > 0 ? (
            <Button variant="secondary" onClick={() => setStep(s => s - 1)} icon={<ArrowLeft size={18} />}>Quay lại</Button>
          ) : <div className="flex-1" />}

          <Button variant="secondary" onClick={skip} icon={<SkipForward size={18} />}>Bỏ qua</Button>

          {step < STEPS.length - 1 ? (
            <Button onClick={() => setStep(s => s + 1)} icon={<ArrowRight size={18} />}>Tiếp theo</Button>
          ) : (
            <Button onClick={finish} icon={<ShieldCheck size={18} />}>Bắt đầu</Button>
          )}
        </div>
      </div>
    </div>
  );
}
