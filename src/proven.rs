// Has the Rattle program in rattle/checker check gates. If it says yes, they are exactly the necessary edges of the graph it was
// given: that is proved, whatever the search in certify.rs did. What is not proved is that graph itself, and the loader.
use std::cell::RefCell;

#[derive(Clone, Debug, PartialEq)]
pub enum Verdict { Proven, Refused, Unchecked(String) }

impl Verdict {
    pub fn text(&self) -> String {
        match self {
            Verdict::Proven => "proven(a formally verified checker confirmed that these are exactly the branch outcomes that every path to the block takes in this CFG)".into(),
            Verdict::Refused => "REFUSED(the verified checker did not accept this answer: a bug in rdis, please report it)".into(),
            Verdict::Unchecked(why) => format!("not checked({why})"),
        }
    }
}

// The program takes requests of up to this many numbers.
const LARGEST: usize = 262144;

#[cfg(all(windows, target_arch = "x86_64"))]
fn ask(request: &[u8]) -> Result<Vec<u8>, String> {
    use rattle_windows::Program;
    static CHECKER: &[u8] = include_bytes!("../rattle/checker/checker.elf");
    thread_local! { static RUNNING: RefCell<Option<Program>> = const { RefCell::new(None) }; }
    RUNNING.with(|r| {
        let mut r = r.borrow_mut();
        if r.is_none() { *r = Some(Program::new(CHECKER).map_err(|e| e.to_string())?); }
        let answer = r.as_mut().unwrap().call(request).map_err(|e| e.to_string());
        if answer.is_err() { *r = None; }
        answer
    })
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
fn ask(_: &[u8]) -> Result<Vec<u8>, String> { Err("the checker is only connected on 64-bit Windows".into()) }

pub fn check(request: &[u8]) -> Verdict {
    if request.len() > LARGEST * 4 { return Verdict::Unchecked("the function is too large for the checker".into()); }
    match ask(request) {
        Ok(answer) if answer == [1] => Verdict::Proven,
        Ok(answer) if answer == [0] => Verdict::Refused,
        Ok(answer) => Verdict::Unchecked(format!("the checker gave {} bytes", answer.len())),
        Err(why) => Verdict::Unchecked(why),
    }
}
