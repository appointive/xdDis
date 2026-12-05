mod flow;
mod induction;
mod loops;
mod unroll;

use super::{Block, Exit, Line, Writer, X86Mode, recover::Recovery};
use crate::analysis::Analysis;
use crate::decode::x86::SimdLane;
use flow::FlowGraph;
pub(super) use induction::name_indices;
use induction::{CounterLoop, Index};
use loops::{NaturalLoop, RotatedLoop};
use std::collections::{BTreeMap, BTreeSet};
use unroll::UnrolledLoop;
pub(super) use unroll::fold_reductions;

pub(super) fn render(
    text: &mut Writer,
    blocks: &BTreeMap<u64, Block>,
    entry: u64,
    report: &Analysis,
    mode: X86Mode,
    recovery: &Recovery,
) -> Option<Vec<Index>> {
    let graph = FlowGraph::new(blocks, entry, &text.resume_points);
    let loops = loops::discover(&graph, entry);
    let unrolled: BTreeMap<_, _> = loops
        .values()
        .filter_map(|candidate| {
            Some((
                candidate.header,
                UnrolledLoop::discover(report, mode, &graph, candidate, recovery)?,
            ))
        })
        .collect();
    render_graph(text, &graph, entry, None, &loops, &unrolled)
}

pub(super) fn render_native(text: &mut Writer, blocks: &BTreeMap<u64, Block>, entry: u64) -> bool {
    let graph = FlowGraph::new(blocks, entry, &text.resume_points);
    let loops = loops::discover(&graph, entry);
    render_graph(text, &graph, entry, None, &loops, &BTreeMap::new()).is_some()
}

/// Render one acyclic pass through a native loop. The caller has cut the latch's
/// edges and will render the condition and control transfer around the body.
pub(super) fn render_iteration(
    blocks: &BTreeMap<u64, Block>,
    entry: u64,
    latch: u64,
) -> Option<Vec<Line>> {
    let mut text = Writer {
        lines: Vec::new(),
        resume_points: BTreeSet::new(),
    };
    let graph = FlowGraph::new(blocks, entry, &text.resume_points);
    if entry != latch {
        render_graph(
            &mut text,
            &graph,
            entry,
            Some(latch),
            &BTreeMap::new(),
            &BTreeMap::new(),
        )?;
    }
    text.body(&blocks[&latch], 1);
    Some(text.lines)
}

fn render_graph(
    text: &mut Writer,
    graph: &FlowGraph<'_>,
    entry: u64,
    stop: Option<u64>,
    loops: &BTreeMap<u64, NaturalLoop>,
    unrolled: &BTreeMap<u64, UnrolledLoop>,
) -> Option<Vec<Index>> {
    let joins = postdominators(graph, graph.addresses(), None);
    let rotated = loops::rotated_loops(graph, entry);
    let mut symbols = BTreeSet::new();
    if !loops.is_empty() {
        for line in &text.lines {
            collect_control_names(&line.text, &mut symbols);
        }
        for block in graph.blocks.values() {
            for line in &block.body {
                collect_control_names(&line.text, &mut symbols);
            }
            match &block.exit {
                Exit::Branch { condition, .. }
                | Exit::Return(condition)
                | Exit::Stop(condition) => collect_control_names(condition, &mut symbols),
                Exit::Switch(switch) => collect_control_names(&switch.selector, &mut symbols),
                _ => {}
            }
        }
    }
    let mut renderer = Renderer {
        text,
        graph,
        joins,
        loops,
        rotated: &rotated,
        rotated_entries: BTreeSet::new(),
        unrolled,
        used: BTreeSet::new(),
        indices: Vec::new(),
        symbols,
        line_limit: text_line_limit(graph.blocks),
    };
    (renderer.region(entry, stop, 1, None, None)
        && renderer.used.len() + usize::from(stop.is_some()) == graph.len())
    .then_some(renderer.indices)
}

struct Renderer<'a> {
    text: &'a mut Writer,
    graph: &'a FlowGraph<'a>,
    // Some(None) represents the synthetic exit rather than an address.
    joins: BTreeMap<u64, Option<u64>>,
    loops: &'a BTreeMap<u64, NaturalLoop>,
    rotated: &'a BTreeMap<u64, RotatedLoop>,
    rotated_entries: BTreeSet<u64>,
    unrolled: &'a BTreeMap<u64, UnrolledLoop>,
    used: BTreeSet<u64>,
    indices: Vec<Index>,
    symbols: BTreeSet<String>,
    line_limit: usize,
}

struct LoopScope<'a> {
    natural_loop: &'a NaturalLoop,
    joins: BTreeMap<u64, Option<u64>>,
    selector: Option<&'a str>,
    counter: Option<&'a CounterLoop>,
}

#[derive(Clone, Copy)]
enum LoopControl {
    Continue,
    Break(usize),
}

impl LoopScope<'_> {
    fn control(&self, address: u64) -> Option<LoopControl> {
        if address == self.natural_loop.header {
            Some(LoopControl::Continue)
        } else {
            self.natural_loop
                .exits
                .binary_search(&address)
                .ok()
                .map(LoopControl::Break)
        }
    }

    fn emit_control(
        &self,
        text: &mut Writer,
        indent: usize,
        origin: Option<u64>,
        condition: Option<&str>,
        control: LoopControl,
    ) {
        let statement = match control {
            LoopControl::Continue => "continue;",
            LoopControl::Break(index) => {
                if let Some(selector) = self.selector {
                    if let Some(condition) = condition {
                        text.indented(indent, origin, format!("if ({condition}) {{"));
                    }
                    let inner = indent + usize::from(condition.is_some());
                    text.indented(inner, origin, format!("{selector} = {index};"));
                    text.indented(inner, origin, "break;");
                    if condition.is_some() {
                        text.indented(indent, None, "}");
                    }
                    return;
                }
                "break;"
            }
        };
        if let Some(condition) = condition {
            text.indented(indent, origin, format!("if ({condition}) {statement}"));
        } else {
            text.indented(indent, origin, statement);
        }
    }
}

impl Renderer<'_> {
    fn region(
        &mut self,
        mut address: u64,
        stop: Option<u64>,
        indent: usize,
        scope: Option<&LoopScope<'_>>,
        mut predecessor: Option<u64>,
    ) -> bool {
        if indent > 64 {
            return false;
        }
        loop {
            if self.text.lines.len() > self.line_limit {
                return false;
            }
            let entering_loop = scope.is_some_and(|scope| scope.natural_loop.header == address)
                && predecessor.is_none();
            if Some(address) == stop && !entering_loop {
                return true;
            }
            if let Some(scope) = scope {
                if !entering_loop {
                    if let Some(control) = scope.control(address) {
                        scope.emit_control(self.text, indent, predecessor, None, control);
                        return true;
                    }
                }
                if !scope.natural_loop.members.contains(&address) {
                    return false;
                }
            }
            let Some(block) = self.graph.blocks.get(&address) else {
                self.text.indented(
                    indent,
                    predecessor,
                    super::transfer(address, self.graph.blocks),
                );
                return true;
            };
            if !entering_loop {
                if let Some(rotated) = self.rotated.get(&address).copied().filter(|candidate| {
                    stop != Some(candidate.body)
                        && stop != Some(candidate.test)
                        && scope.is_none_or(|scope| {
                            scope.natural_loop.members.contains(&candidate.body)
                                && scope.natural_loop.members.contains(&candidate.test)
                        })
                }) {
                    if !self.render_rotated(rotated, address, indent) {
                        return false;
                    }
                    predecessor = Some(self.graph.blocks[&rotated.test].exit_address);
                    address = rotated.follow;
                    continue;
                }
                if let Some(natural_loop) = self.loops.get(&address).filter(|candidate| {
                    (candidate.members.len() > 1 || self.unrolled.contains_key(&address))
                        && stop.is_none_or(|stop| !candidate.members.contains(&stop))
                        && scope.is_none_or(|scope| {
                            candidate.members.is_subset(&scope.natural_loop.members)
                        })
                }) {
                    let selector =
                        (natural_loop.exits.len() > 1).then(|| self.fresh_name("exit_path"));
                    if !self.render_loop(natural_loop, block, indent, selector.as_deref()) {
                        return false;
                    }
                    predecessor = Some(block.exit_address);
                    if let Some(selector) = selector {
                        let joins = scope.map_or(&self.joins, |scope| &scope.joins);
                        let join = loop_join(natural_loop, joins);
                        if !self.render_exit_paths(natural_loop, &selector, join, indent, scope) {
                            return false;
                        }
                        if let Some(join) = join {
                            address = join;
                            continue;
                        }
                        return true;
                    }
                    address = natural_loop.exits[0];
                    continue;
                }
            }
            // Independent exit arms may share a short returning epilogue.
            // Repeating that terminal block cannot run both arms or form a cycle.
            if !self.used.insert(address)
                && !(matches!(self.graph.exit(address), Exit::Return(_)) && block.body.len() <= 16)
            {
                return false;
            }
            self.text.resume_anchor(address, indent);
            let origin = Some(block.exit_address);
            predecessor = origin;
            let joins = scope.map_or(&self.joins, |scope| &scope.joins);
            if let Some((scope, counter)) = scope
                .and_then(|scope| scope.counter.map(|counter| (scope, counter)))
                .filter(|(_, counter)| counter.latch == address)
            {
                self.text
                    .body_lines(&block.body[..counter.step_start], indent);
                address = scope.natural_loop.header;
                continue;
            }
            match self.graph.exit(address) {
                Exit::Goto(target) => {
                    self.text.body(block, indent);
                    address = *target;
                }
                Exit::Return(_) | Exit::DecodeGap { .. } | Exit::Stop(_) => {
                    self.text.body(block, indent);
                    self.text.exit(block, self.graph.blocks, indent);
                    return true;
                }
                Exit::Switch(switch) => {
                    let Some(&join) = joins.get(&address) else {
                        return false;
                    };
                    self.text.body(block, indent);
                    self.text
                        .indented(indent, origin, format!("switch ({}) {{", switch.selector));
                    let outside = self.used.clone();
                    let mut covered = outside.clone();
                    let start = self.text.lines.len();
                    let arms = switch
                        .arms
                        .iter()
                        .map(|arm| (&arm.labels[..], arm.target))
                        .chain(std::iter::once((&[][..], switch.default)));
                    for (labels, target) in arms {
                        // Sibling cases may share short tails before the global join.
                        self.used.clone_from(&outside);
                        if labels.is_empty() {
                            self.text.indented(indent + 1, origin, "default:");
                        } else {
                            for label in labels {
                                self.text
                                    .indented(indent + 1, origin, format!("case {label}:"));
                            }
                        }
                        // A case body may declare temporary variables, so give it its own C scope.
                        self.text.indented(indent + 2, None, "{");
                        if !self.region(target, join, indent + 3, scope, origin) {
                            return false;
                        }
                        if self.text.lines.len() - start > 4096 {
                            return false;
                        }
                        covered.extend(self.used.iter().copied());
                        if join.is_some() {
                            self.text.indented(indent + 3, None, "break;");
                        }
                        self.text.indented(indent + 2, None, "}");
                    }
                    self.used = covered;
                    self.text.indented(indent, None, "}");
                    if let Some(join) = join {
                        address = join;
                    } else {
                        return true;
                    }
                }
                Exit::Branch {
                    condition,
                    taken,
                    other,
                } if taken == other => {
                    self.text.body(block, indent);
                    self.text
                        .indented(indent, origin, format!("(void)({condition});"));
                    address = *taken;
                }
                Exit::Branch {
                    condition,
                    taken,
                    other,
                } if !entering_loop && (*taken == address || *other == address) => {
                    let (condition, next) = if *taken == address {
                        (condition.clone(), *other)
                    } else {
                        (invert(condition), *taken)
                    };
                    self.text.indented(indent, Some(address), "do {");
                    self.text.body(block, indent + 1);
                    self.text
                        .indented(indent, origin, format!("}} while ({condition});"));
                    address = next;
                }
                Exit::Branch {
                    condition,
                    taken,
                    other,
                } => {
                    if let Some(scope) = scope {
                        let taken_control = scope.control(*taken);
                        let other_control = scope.control(*other);
                        let control = if matches!(other_control, Some(LoopControl::Break(_))) {
                            other_control.map(|control| (invert(condition), control, *taken))
                        } else if let Some(control) = taken_control {
                            Some((condition.clone(), control, *other))
                        } else {
                            other_control.map(|control| (invert(condition), control, *taken))
                        };
                        if let Some((condition, control, next)) = control {
                            self.text.body(block, indent);
                            scope.emit_control(
                                self.text,
                                indent,
                                origin,
                                Some(&condition),
                                control,
                            );
                            address = next;
                            continue;
                        }
                    }
                    let Some(&join) = joins.get(&address) else {
                        return false;
                    };
                    if join == Some(address) {
                        return false;
                    }
                    let (condition, first, second) = if join == Some(*taken) {
                        (invert(condition), *other, *taken)
                    } else {
                        (condition.clone(), *taken, *other)
                    };
                    self.text.body(block, indent);
                    self.text
                        .indented(indent, origin, format!("if ({condition}) {{"));
                    let sibling = (Some(second) != join)
                        .then(|| (self.used.clone(), self.rotated_entries.clone()));
                    if !self.region(first, join, indent + 1, scope, origin) {
                        return false;
                    }
                    if let Some((mut covered, mut entries)) = sibling {
                        // Vector and scalar paths can share a tail conditionally.
                        // Render each arm from the state before the branch.
                        std::mem::swap(&mut self.used, &mut covered);
                        std::mem::swap(&mut self.rotated_entries, &mut entries);
                        self.text.indented(indent, None, "} else {");
                        if !self.region(second, join, indent + 1, scope, origin) {
                            return false;
                        }
                        self.used.extend(covered);
                        self.rotated_entries.extend(entries);
                    }
                    self.text.indented(indent, None, "}");
                    if let Some(join) = join {
                        address = join;
                    } else {
                        return true;
                    }
                }
            }
        }
    }

    fn render_rotated(&mut self, candidate: RotatedLoop, entry: u64, indent: usize) -> bool {
        if !self.rotated_entries.insert(entry) {
            return false;
        }
        let body = &self.graph.blocks[&candidate.body];
        let test = &self.graph.blocks[&candidate.test];
        let Exit::Branch {
            condition, taken, ..
        } = self.graph.exit(candidate.test)
        else {
            return false;
        };
        let condition = if *taken == candidate.body {
            condition.clone()
        } else {
            invert(condition)
        };
        let origin = Some(test.exit_address);
        self.used.extend([candidate.body, candidate.test]);
        if entry == candidate.body {
            self.text.indented(indent, Some(entry), "do {");
            self.text.resume_anchor(candidate.body, indent + 1);
            self.text.body(body, indent + 1);
            self.text.resume_anchor(candidate.test, indent + 1);
            self.text.body(test, indent + 1);
            self.text
                .indented(indent, origin, format!("}} while ({condition});"));
        } else if test.body.is_empty() {
            self.text.resume_anchor(candidate.test, indent);
            self.text
                .indented(indent, origin, format!("while ({condition}) {{"));
            self.text.resume_anchor(candidate.body, indent + 1);
            self.text.body(body, indent + 1);
            self.text.indented(indent, None, "}");
        } else {
            self.text.indented(indent, Some(entry), "while (true) {");
            self.text.resume_anchor(candidate.test, indent + 1);
            self.text.body(test, indent + 1);
            self.text.indented(
                indent + 1,
                origin,
                format!("if ({}) break;", invert(&condition)),
            );
            self.text.resume_anchor(candidate.body, indent + 1);
            self.text.body(body, indent + 1);
            self.text.indented(indent, None, "}");
        }
        true
    }

    fn render_loop(
        &mut self,
        natural_loop: &NaturalLoop,
        header: &Block,
        indent: usize,
        selector: Option<&str>,
    ) -> bool {
        let counter = CounterLoop::discover(self.graph, natural_loop)
            .filter(|counter| !self.text.resume_points.contains(&counter.latch));
        let unrolled = self.unrolled.get(&natural_loop.header);
        if let Some(unrolled) =
            unrolled.filter(|_| counter.is_none() && natural_loop.members.len() == 1)
        {
            return self.render_unrolled_body(natural_loop, header, unrolled, indent);
        }
        let initializer = counter
            .as_ref()
            .and_then(|counter| counter.initializer(self.graph, natural_loop))
            .and_then(|(line, tail)| {
                let row = self.text.lines.len().checked_sub(tail.len() + 1)?;
                let padding = "    ".repeat(indent);
                let visible = std::iter::once(line).chain(tail);
                self.text.lines[row..]
                    .iter()
                    .zip(visible)
                    .all(|(previous, lifted)| {
                        previous.address == lifted.address
                            && previous.text.strip_prefix(&padding) == Some(lifted.text.as_str())
                    })
                    .then_some((line, row))
            });
        if let Some((_, row)) = initializer {
            self.text.lines.remove(row);
        }
        let initializer = initializer.map(|(line, _)| line);
        if let Some(unrolled) = unrolled {
            self.unroll_note(natural_loop, unrolled, indent);
        }
        let output_start = self.text.lines.len();
        let scope = LoopScope {
            natural_loop,
            joins: postdominators(
                self.graph,
                natural_loop.members.iter().copied(),
                Some(natural_loop.header),
            ),
            selector,
            counter: counter.as_ref(),
        };
        if let Some(selector) = selector {
            let initial_value = counter
                .as_ref()
                .map_or_else(String::new, |counter| format!(" = {}", counter.guard_exit));
            self.text.indented(
                indent,
                None,
                format!("unsigned int {selector}{initial_value};"),
            );
        }
        let follow = natural_loop.exits[0];
        let guard = match self.graph.exit(natural_loop.header) {
            Exit::Branch {
                condition,
                taken,
                other,
            } if selector.is_none() && header.body.is_empty() => {
                if *taken == follow && *other != natural_loop.header {
                    Some((invert(condition), *other))
                } else if *other == follow && *taken != natural_loop.header {
                    Some((condition.clone(), *taken))
                } else {
                    None
                }
            }
            _ => None,
        };
        let mut index = None;
        let (start, predecessor) = if let Some(counter) = &counter {
            if !counter.post_tested {
                if !self.used.insert(natural_loop.header) {
                    return false;
                }
                self.text.resume_anchor(natural_loop.header, indent);
            }
            let (check, step) = if counter.post_tested {
                let first = self.fresh_name("first_iteration");
                self.text
                    .indented(indent, None, format!("bool {first} = true;"));
                (
                    format!("{first} || ({})", counter.condition),
                    format!("{}, {first} = false", counter.step),
                )
            } else {
                (counter.condition.clone(), counter.step.clone())
            };
            let origin = Some(counter.test_address);
            let init = initializer.map_or("", |line| line.text.trim_end_matches(';'));
            let start = self.text.lines.len();
            let name = unrolled
                .and_then(|loop_| loop_.index.clone())
                .unwrap_or_else(|| counter.name.clone());
            let has_initializer = initializer.is_some() && name == counter.name;
            index = Some(Index {
                name,
                lines: start..start,
                has_initializer,
                unrolled: unrolled.is_some(),
            });
            if init.len() + check.len() + step.len() > 99 {
                self.text.indented(
                    indent,
                    initializer.and_then(|line| line.address).or(origin),
                    format!("for ({init};"),
                );
                self.text.indented(indent + 1, origin, format!(" {check};"));
                let step_origin =
                    self.graph.blocks[&counter.latch].body[counter.step_start].address;
                self.text
                    .indented(indent + 1, step_origin, format!(" {step}) {{"));
            } else {
                self.text
                    .indented(indent, origin, format!("for ({init}; {check}; {step}) {{"));
            }
            (counter.start, origin.filter(|_| !counter.post_tested))
        } else if let Some((condition, body)) = guard {
            if !self.used.insert(natural_loop.header) {
                return false;
            }
            self.text.resume_anchor(natural_loop.header, indent);
            let origin = Some(header.exit_address);
            self.text
                .indented(indent, origin, format!("while ({condition}) {{"));
            (body, origin)
        } else {
            if let Some(name) = unrolled.and_then(|loop_| loop_.index.clone()) {
                let start = self.text.lines.len();
                index = Some(Index {
                    name,
                    lines: start..start,
                    has_initializer: false,
                    unrolled: true,
                });
            }
            self.text
                .indented(indent, Some(natural_loop.header), "while (true) {");
            (natural_loop.header, None)
        };
        if !self.region(
            start,
            Some(natural_loop.header),
            indent + 1,
            Some(&scope),
            predecessor,
        ) {
            return false;
        }
        self.text.indented(indent, None, "}");
        if let Some(mut index) = index {
            index.lines.end = self.text.lines.len();
            self.indices.push(index);
        }
        if let Some(unrolled) = unrolled {
            unrolled.rewrite_offsets(&mut self.text.lines[output_start..]);
        }
        true
    }

    fn unroll_note(&mut self, natural_loop: &NaturalLoop, evidence: &UnrolledLoop, indent: usize) {
        let iteration = if natural_loop.members.len() > 1 {
            "complete iteration"
        } else {
            "iteration"
        };
        let label = if let Some(vector) = evidence.vector {
            let data = vector.element.map_or_else(
                || format!("{} bytes", vector.bytes),
                |lane| {
                    let count = vector.bytes / lane.bytes();
                    match lane {
                        SimdLane::F32 => format!("{count} float elements"),
                        SimdLane::F64 => format!("{count} double elements"),
                        _ => format!("{count} x {}-bit elements", lane.bytes() * 8),
                    }
                },
            );
            let (kind, bound) = if vector.masked {
                ("Masked SIMD loop", "up to ")
            } else {
                ("SIMD loop", "")
            };
            let conversion = vector.conversion.map_or_else(String::new, |(from, to)| {
                format!(" ({} to {})", from.c_name(), to.c_name())
            });
            format!(
                "{kind}: {}-bit vectors, {bound}{data} per {iteration}{conversion}",
                vector.width
            )
        } else {
            format!(
                "Unrolled loop: {} consecutive elements per {iteration}",
                evidence.lanes
            )
        };
        self.text
            .indented(indent, Some(natural_loop.header), format!("/* {label}. */"));
    }

    fn render_unrolled_body(
        &mut self,
        natural_loop: &NaturalLoop,
        block: &Block,
        unrolled: &UnrolledLoop,
        indent: usize,
    ) -> bool {
        let address = natural_loop.header;
        let Exit::Branch {
            condition,
            taken,
            other,
        } = self.graph.exit(address)
        else {
            return false;
        };
        if !self.used.insert(address) {
            return false;
        }
        let condition = if *taken == address {
            condition.clone()
        } else if *other == address {
            invert(condition)
        } else {
            return false;
        };
        self.text.resume_anchor(address, indent);
        self.unroll_note(natural_loop, unrolled, indent);
        let start = self.text.lines.len();
        self.text.indented(indent, Some(address), "do {");
        self.text.body(block, indent + 1);
        self.text.indented(
            indent,
            Some(block.exit_address),
            format!("}} while ({condition});"),
        );
        let end = self.text.lines.len();
        unrolled.rewrite_offsets(&mut self.text.lines[start..end]);
        if let Some(name) = &unrolled.index {
            self.indices.push(Index {
                name: name.clone(),
                lines: start..end,
                has_initializer: false,
                unrolled: true,
            });
        }
        true
    }

    fn render_exit_paths(
        &mut self,
        natural_loop: &NaturalLoop,
        selector: &str,
        join: Option<u64>,
        indent: usize,
        scope: Option<&LoopScope<'_>>,
    ) -> bool {
        let outside = self.used.clone();
        let mut covered = outside.clone();
        let start = self.text.lines.len();
        let mut first = true;
        let fallthrough = join.is_some_and(|address| natural_loop.exits.contains(&address));
        for (index, &target) in natural_loop.exits.iter().enumerate() {
            if Some(target) == join {
                continue;
            }
            self.used.clone_from(&outside);
            let arm = if first {
                first = false;
                format!("if ({selector} == {index}) {{")
            } else if !fallthrough && index + 1 == natural_loop.exits.len() {
                "} else {".to_owned()
            } else {
                format!("}} else if ({selector} == {index}) {{")
            };
            self.text.indented(indent, None, arm);
            let origin = Some(self.graph.blocks[&natural_loop.header].exit_address);
            if !self.region(target, join, indent + 1, scope, origin)
                || self.text.lines.len() - start > 4096
            {
                return false;
            }
            covered.extend(self.used.iter().copied());
        }
        self.used = covered;
        if !first {
            self.text.indented(indent, None, "}");
        }
        true
    }

    fn fresh_name(&mut self, base: &str) -> String {
        if self.symbols.insert(base.to_owned()) {
            return base.to_owned();
        }
        for suffix in 2.. {
            let name = format!("{base}_{suffix}");
            if self.symbols.insert(name.clone()) {
                return name;
            }
        }
        unreachable!()
    }
}

fn text_line_limit(blocks: &BTreeMap<u64, Block>) -> usize {
    blocks
        .values()
        .map(|block| block.body.len() + 4)
        .sum::<usize>()
        .saturating_mul(8)
        .saturating_add(4096)
}

fn collect_control_names(text: &str, symbols: &mut BTreeSet<String>) {
    if !text.contains("exit_path") && !text.contains("first_iteration") {
        return;
    }
    symbols.extend(
        text.split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
            .filter(|word| word.starts_with("exit_path") || word.starts_with("first_iteration"))
            .map(str::to_owned),
    );
}

fn loop_join(natural_loop: &NaturalLoop, joins: &BTreeMap<u64, Option<u64>>) -> Option<u64> {
    let mut address = natural_loop.header;
    for _ in 0..=natural_loop.members.len() {
        address = joins.get(&address).copied().flatten()?;
        if !natural_loop.members.contains(&address) {
            return Some(address);
        }
    }
    None
}

fn targets(exit: &Exit) -> impl Iterator<Item = u64> + '_ {
    let (first, second, arms) = match exit {
        Exit::Goto(target) => (Some(*target), None, &[][..]),
        Exit::Branch { taken, other, .. } => (Some(*taken), Some(*other), &[][..]),
        Exit::Switch(switch) => (Some(switch.default), None, &switch.arms[..]),
        _ => (None, None, &[][..]),
    };
    [first, second]
        .into_iter()
        .flatten()
        .chain(arms.iter().map(|arm| arm.target))
}

fn invert(condition: &str) -> String {
    // Only invert the outer comparison found outside casts, calls and nested
    // operands. In particular, leave unknown x86 predicates intact.
    let mut depth = 0;
    for (index, byte) in condition.bytes().enumerate() {
        match byte {
            b'(' => depth += 1,
            b')' => depth -= 1,
            b' ' if depth == 0 => {
                for (op, opposite) in [
                    (" == ", " != "),
                    (" != ", " == "),
                    (" <= ", " > "),
                    (" >= ", " < "),
                    (" < ", " >= "),
                    (" > ", " <= "),
                ] {
                    if condition[index..].starts_with(op) {
                        return format!(
                            "{}{opposite}{}",
                            &condition[..index],
                            &condition[index + op.len()..]
                        );
                    }
                }
            }
            _ => {}
        }
    }
    format!("!({condition})")
}

fn postdominators(
    graph: &FlowGraph<'_>,
    addresses: impl Iterator<Item = u64>,
    cut_back_edges_to: Option<u64>,
) -> BTreeMap<u64, Option<u64>> {
    let addresses: Vec<_> = addresses.collect();
    let ids: BTreeMap<_, _> = addresses
        .iter()
        .enumerate()
        .map(|(index, &addr)| (addr, index))
        .collect();
    let exit = addresses.len();
    let mut successors = vec![Vec::new(); exit + 1];
    let mut predecessors = vec![Vec::new(); exit + 1];
    for (index, address) in addresses.iter().enumerate() {
        let to = &mut successors[index];
        to.extend(targets(graph.exit(*address)).map(|target| {
            if Some(target) == cut_back_edges_to {
                exit
            } else {
                ids.get(&target).copied().unwrap_or(exit)
            }
        }));
        if to.is_empty() {
            to.push(exit);
        }
        to.sort_unstable();
        to.dedup();
        for &target in to.iter() {
            predecessors[target].push(index);
        }
    }

    // Reverse postorder of the reversed graph, without recursion on large
    // functions. Blocks that never reach an exit have no computed join.
    let mut stack = vec![(exit, 0)];
    let mut visited = vec![false; exit + 1];
    visited[exit] = true;
    let mut order = Vec::new();
    while let Some((node, cursor)) = stack.last_mut() {
        if let Some(&next) = predecessors[*node].get(*cursor) {
            *cursor += 1;
            if !visited[next] {
                visited[next] = true;
                stack.push((next, 0));
            }
        } else {
            order.push(*node);
            stack.pop();
        }
    }
    order.reverse();
    let mut rank = vec![usize::MAX; exit + 1];
    for (index, &node) in order.iter().enumerate() {
        rank[node] = index;
    }
    let mut parent = vec![None; exit + 1];
    parent[exit] = Some(exit);
    loop {
        let mut changed = false;
        for &node in &order[1..] {
            let mut ready = successors[node]
                .iter()
                .copied()
                .filter(|&dst| parent[dst].is_some());
            let Some(mut common) = ready.next() else {
                continue;
            };
            for mut next in ready {
                while common != next {
                    while rank[common] > rank[next] {
                        common = parent[common].unwrap();
                    }
                    while rank[next] > rank[common] {
                        next = parent[next].unwrap();
                    }
                }
            }
            let joined = Some(common);
            if parent[node] != joined {
                changed = true;
                parent[node] = joined;
            }
        }
        if !changed {
            break;
        }
    }
    addresses
        .iter()
        .enumerate()
        .filter_map(|(node, &address)| Some((address, addresses.get(parent[node]?).copied())))
        .collect()
}
